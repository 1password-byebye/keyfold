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
fn registry_lists_active_providers_and_reserved_future_providers() {
    let reg = MigrationRegistry::default();
    let descs = reg.descriptors();
    assert_eq!(descs.len(), 6);
    assert_eq!(descs[0].id, MigrationSourceId::OnePassword);
    assert_eq!(descs[0].status, MigrationProviderStatus::Available);
    assert!(descs[0].supports_live_cli);

    assert_eq!(descs[1].id, MigrationSourceId::ApplePasswords);
    assert_eq!(descs[1].status, MigrationProviderStatus::Available);

    assert_eq!(descs[2].id, MigrationSourceId::CredentialExchange);
    assert_eq!(descs[2].status, MigrationProviderStatus::Available);

    assert_eq!(descs[3].id, MigrationSourceId::ChromeEdge);
    assert_eq!(descs[3].status, MigrationProviderStatus::ComingSoon);

    // Reserved providers cleanly return ProviderNotYetImplemented
    let err = reg
        .parse_for_provider("chrome_edge", "Passwords.csv", b"name,url,username,password\n")
        .unwrap_err();
    assert_eq!(
        err,
        MigrationError::ProviderNotYetImplemented(MigrationSourceId::ChromeEdge)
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
    assert!(
        login.totp_secret.contains("secret=JBSWY3DPEHPK3PXP")
            && login.totp_secret.contains("issuer=GitHub"),
        "1PUX TOTP must preserve full URI metadata (`F613`): {}",
        login.totp_secret
    );
    assert_eq!(
        keyfold_crypto::parse_otp_input(&login.totp_secret)
            .unwrap()
            .secret
            .as_str(),
        "JBSWY3DPEHPK3PXP"
    );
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
    assert!(
        preview.items[0].totp_secret.contains("secret=GEZDGNBVGY3TQOJQ")
            && preview.items[0].totp_secret.contains("issuer=CF"),
        "1Password CSV TOTP must preserve full URI metadata (`F613`): {}",
        preview.items[0].totp_secret
    );
    assert_eq!(
        keyfold_crypto::parse_otp_input(&preview.items[0].totp_secret)
            .unwrap()
            .secret
            .as_str(),
        "GEZDGNBVGY3TQOJQ"
    );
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
    assert!(
        preview.items[0].totp_secret.contains("secret=JBSWY3DPEHPK3PXP"),
        "op CLI TOTP must preserve full URI metadata (`F613`): {}",
        preview.items[0].totp_secret
    );
    assert_eq!(
        keyfold_crypto::parse_otp_input(&preview.items[0].totp_secret)
            .unwrap()
            .secret
            .as_str(),
        "JBSWY3DPEHPK3PXP"
    );
    assert!(preview.items[1].dev_meta.ssh_private_key.contains("OP_CLI_KEY"));
    assert_eq!(preview.items[1].dev_meta.ssh_public_key, "ssh-ed25519 AAAA_OP_PUB");
}

#[test]
fn live_op_cli_documents_are_read_as_the_cli_printed_them() {
    let login = |id: &str, password_members: &str| {
        format!(
            r#"{{"id":"{id}","title":"Site {id}","category":"LOGIN","urls":[{{"href":"https://{id}.example"}}],
               "fields":[{{"id":"username","purpose":"USERNAME","value":"me"}},
                         {{"id":"password","purpose":"PASSWORD",{password_members}}}]}}"#
        )
    };
    use crate::providers::onepassword::op_cli_record;
    let reg = MigrationRegistry::default();
    let parse = |documents: &[String]| {
        let mut bytes = Vec::new();
        for doc in documents {
            bytes.extend(op_cli_record(doc.as_bytes(), bytes.len())?);
        }
        reg.parse_for_provider("onepassword", "op-live.json", &bytes)
    };

    let preview = parse(&[login("a", r#""value":"pw-a""#), login("b", r#""value":"pw-b""#)]).unwrap();
    assert_eq!(preview.detected_format, "1password_op_cli");
    assert_eq!(preview.items.iter().map(|i| i.password.as_str()).collect::<Vec<_>>(), ["pw-a", "pw-b"]);

    // A member written twice is refused as in an export file, and takes the preview with it.
    let twice = [login("a", r#""value":"pw-a""#), login("b", r#""value":"one","value":"two""#)];
    assert_eq!(parse(&twice).err(), Some(MigrationError::MalformedJson("duplicate_json_member".into())));

    let joined = format!("{}\u{1E}{}", login("a", r#""value":"one""#), login("b", r#""value":"two""#));
    assert!(parse(&[joined]).is_err(), "two objects returned by one invocation");
    let escaped = login("c", r#""value":"a\u001eb""#);
    assert_eq!(parse(&[escaped]).unwrap().items[0].password, "a\u{1E}b");
    assert_eq!(op_cli_record(b"{}", usize::MAX), Err(MigrationError::InputTooLarge));
    assert_eq!(op_cli_record(b"{}", 0).unwrap(), b"\x1E{}\n");

    // So is a document that is not one complete object.
    for broken in [r#"{"id":"a"},{"id":"b"}"#, r#"[{"id":"a"}]"#, r#"{"id":"a""#, "pw", "", "  "] {
        assert!(parse(&[login("a", r#""value":"pw-a""#), broken.to_string()]).is_err(), "{broken}");
    }
}

/// Runs the core shred path across platforms (`F1107`):
/// - On Unix, exercises the built-in isolated staging unlink via the standard entrypoints.
/// - On non-Unix (Windows), verifies both that omitting a handle-delete callback is refused
///   fail-closed without touching the file AND that supplying `delete_open_handle` executes the
///   full verification, zero-overwrite, pre-truncate sync, and open-handle callback protocol.
fn shred_verified_for_core_test(
    path: &std::path::Path,
    expected_sha256: Option<&[u8; 32]>,
    expected_identity: Option<crate::ExportFileIdentity>,
    max_bytes: usize,
) -> Result<(), MigrationError> {
    #[cfg(unix)]
    {
        crate::secure_shred_verified_export_file_with_identity(
            path,
            expected_sha256,
            expected_identity,
            max_bytes,
        )
    }
    #[cfg(not(unix))]
    {
        let before = std::fs::read(path).ok();
        let no_cb_err = crate::secure_shred_verified_export_file_with_identity(
            path,
            expected_sha256,
            expected_identity,
            max_bytes,
        )
        .unwrap_err();
        assert!(
            matches!(
                no_cb_err,
                MigrationError::SecureShredRefused(ref r) if r == "handle_delete_callback_required"
            ),
            "Windows core shred without open-handle delete callback must fail closed: {no_cb_err:?}"
        );
        if let Some(bytes) = before {
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
        let mut callback_ran = false;
        let res = crate::secure_shred_verified_export_file_with_delete(
            path,
            expected_sha256,
            expected_identity,
            max_bytes,
            |_, meta| Some(crate::export_file_identity(meta)),
            Some(|open_file: &std::fs::File| {
                assert_eq!(open_file.metadata().unwrap().len(), 0);
                callback_ran = true;
                Ok(())
            }),
        );
        if res.is_ok() {
            assert!(callback_ran, "open-handle delete callback must run on verified shred");
            let _ = std::fs::remove_file(path);
        }
        res
    }
}

#[test]
fn secure_shred_only_allows_export_files_and_deletes_cleanly() {
    let dir = std::env::temp_dir().join(format!("keyfold-shred-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let bad_path = dir.join("important.txt");
    std::fs::write(&bad_path, b"do not delete").unwrap();
    let err = shred_verified_for_core_test(&bad_path, None, None, crate::zip_inflate::MAX_ARCHIVE_BYTES)
        .unwrap_err();
    assert!(matches!(err, MigrationError::SecureShredRefused(ref r) if r == "only_export_extensions_allowed"));
    assert!(bad_path.exists());

    let csv_path = dir.join("temp_export.csv");
    std::fs::write(&csv_path, b"Title,Password\nGitHub,SuperSecret123\n").unwrap();
    shred_verified_for_core_test(&csv_path, None, None, crate::zip_inflate::MAX_ARCHIVE_BYTES).unwrap();
    assert!(!csv_path.exists());

    let cxf_path = dir.join("temp_export.cxf");
    std::fs::write(&cxf_path, b"{}").unwrap();
    shred_verified_for_core_test(&cxf_path, None, None, crate::zip_inflate::MAX_ARCHIVE_BYTES).unwrap();
    assert!(!cxf_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fido_cxf_v1_import_and_export_roundtrip_with_live_passkey_signing() {
    let created = keyfold_crypto::create_passkey_credential("github.com", true).unwrap();
    let pk_cred_id_b64 = base64url_encode(&created.credential_id);
    let pk_key_b64 = base64url_encode(created.private_key_pkcs8.as_der());
    let pk_user_handle_b64 = base64url_encode(b"user-handle-42");

    let cxf_json = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporter": "1Password",
          "timestamp": 1765800000,
          "accounts": [{{
            "id": "acc-1",
            "username": "alice",
            "email": "alice@example.com",
            "fullName": "Personal",
            "collections": [{{
              "id": "col-work",
              "title": "Work Vault",
              "items": [{{"itemId": "it-pk-only"}}, {{"itemId": "it-hybrid"}}]
            }}],
            "items": [
              {{
                "id": "it-pk-only",
                "title": "GitHub Passkey",
                "favorite": true,
                "creationAt": 1765700000,
                "modifiedAt": 1765750000,
                "credentials": [
                  {{
                    "type": "passkey",
                    "credentialId": "{pk_cred_id_b64}",
                    "rpId": "github.com",
                    "username": "alice-gh",
                    "userDisplayName": "Alice Dev",
                    "userHandle": "{pk_user_handle_b64}",
                    "key": "{pk_key_b64}"
                  }}
                ]
              }},
              {{
                "id": "it-hybrid",
                "title": "Cloudflare",
                "scope": {{"urls": ["https://dash.cloudflare.com/login"]}},
                "credentials": [
                  {{
                    "type": "basic-auth",
                    "username": {{"fieldType": "string", "value": "ops@acme.io"}},
                    "password": {{"fieldType": "concealed-string", "value": "Hybrid#Pass!99"}}
                  }},
                  {{
                    "type": "totp",
                    "secret": "JBSWY3DPEHPK3PXP"
                  }},
                  {{
                    "type": "passkey",
                    "credentialId": "{pk_cred_id_b64}",
                    "rpId": "cloudflare.com",
                    "username": "ops@acme.io",
                    "userDisplayName": "Ops",
                    "userHandle": "{pk_user_handle_b64}",
                    "key": "{pk_key_b64}"
                  }}
                ]
              }},
              {{
                "id": "it-bad-pk",
                "title": "Corrupted Key",
                "credentials": [
                  {{
                    "type": "passkey",
                    "credentialId": "YWJj",
                    "rpId": "bad.example",
                    "username": "u",
                    "userHandle": "dQ",
                    "key": "not-a-valid-pkcs8-key"
                  }}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let reg = MigrationRegistry::default();
    // Works via `cxf`, `apple_passwords`, AND `onepassword` providers!
    let preview = reg
        .parse_for_provider("onepassword", "1password-export.cxf", cxf_json.as_bytes())
        .unwrap();
    assert_eq!(preview.detected_format, "fido_cxf_v1");
    assert_eq!(preview.summary.total_items, 2);
    assert_eq!(preview.summary.login_count, 2);
    assert_eq!(preview.summary.passkey_count, 2);
    assert_eq!(preview.summary.totp_count, 1);
    assert_eq!(preview.summary.skipped_count, 1);
    assert!(!preview.summary.warnings.is_empty());

    // 1. Passwordless passkey-only Login item (1Password model)
    let pk_only = &preview.items[0];
    assert_eq!(pk_only.item_kind, "login");
    assert_eq!(pk_only.source_vault, "Work Vault");
    assert_eq!(pk_only.username, "alice-gh");
    assert!(pk_only.password.is_empty());
    assert_eq!(pk_only.domains, vec!["github.com".to_string()]);
    assert_eq!(pk_only.passkeys.len(), 1);
    assert!(format!("{:?}", pk_only.passkeys[0]).contains("REDACTED"));

    // Imported passkey private key MUST sign a real WebAuthn assertion cleanly
    let imported_der = base64url_decode_flexible(&pk_only.passkeys[0].private_key_pkcs8).unwrap();
    let challenge_hash = [0x42u8; 32];
    let assertion =
        keyfold_crypto::sign_passkey_assertion(&imported_der, "github.com", &challenge_hash, true)
            .unwrap();
    keyfold_crypto::verify_passkey_assertion_for_pkcs8(
        &imported_der,
        &assertion.authenticator_data,
        &challenge_hash,
        &assertion.signature_der,
    )
    .unwrap();

    // 2. Hybrid Login item (password + TOTP + passkey)
    let hybrid = &preview.items[1];
    assert_eq!(hybrid.password, "Hybrid#Pass!99");
    assert_eq!(hybrid.totp_secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(hybrid.passkeys.len(), 1);
    assert_eq!(hybrid.passkeys[0].rp_id, "cloudflare.com");

    // 3. Export back to FIDO CXF v1 JSON and re-import to verify lossless roundtrip & wire spec
    let exported = providers::cxf::export_items_to_cxf_json("Keyfold", &preview.items, 1765800001);
    assert!(exported.contains("\"exporterRpId\":\"app.keyfold\""));
    assert!(!exported.contains("\"exporterRelyingPartyIdentifier\""));
    assert!(exported.contains("\"item\":\""));
    assert!(!exported.contains("\"itemId\":\""));
    let reparsed = reg
        .parse_for_provider("cxf", "keyfold.cxf", exported.as_bytes())
        .unwrap();
    assert_eq!(reparsed.summary.total_items, 2);
    assert_eq!(reparsed.summary.passkey_count, 2);
    assert_eq!(reparsed.items[0].source_vault, "Work Vault");
    assert_eq!(
        base64url_decode_flexible(&reparsed.items[0].source_id).unwrap().len(),
        16
    );
    assert_eq!(reparsed.items[0].passkeys[0].credential_id, pk_cred_id_b64);
    assert_eq!(reparsed.items[0].passkeys[0].private_key_pkcs8, pk_key_b64);
    assert_eq!(reparsed.items[1].totp_secret, "JBSWY3DPEHPK3PXP");
}

#[test]
fn cxf_spec_edge_cases_isolation_totp_params_server_db_ssh_and_dropped_counts() {
    let pk = keyfold_crypto::create_passkey_credential("example.com", true).unwrap();
    let pk_cred_id = base64url_encode(&pk.credential_id);
    let pk_key = base64url_encode(pk.private_key_pkcs8.as_der());
    let pk_handle = base64url_encode(b"u-1");

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.example.mgr",
          "exporterDisplayName": "SpecMgr",
          "timestamp": 1765900000,
          "accounts": [{{
            "id": "acc-1",
            "fullName": "Vault A",
            "collections": [{{
              "id": "c-1",
              "title": "Eng",
              "items": [{{"item": "i-mix"}}, {{"item": "i-totp-only"}}, {{"item": "i-api"}}, {{"item": "i-ssh"}}]
            }}],
            "items": [
              {{
                "id": "i-mix",
                "title": "Example Mixed",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{pk_cred_id}", "rpId": "example.com", "username": "nick", "userHandle": "{pk_handle}", "key": "{pk_key}"}},
                  {{"type": "api-key", "key": {{"value": "sk-secret-api-999"}}, "keyType": {{"value": "Stripe"}}}},
                  {{"type": "basic-auth", "username": {{"value": "real@example.com"}}, "password": {{"value": "LoginPass!1"}}}},
                  {{"type": "passkey", "credentialId": "YmFk", "rpId": "example.com", "username": "u", "userHandle": "dQ", "key": "invalid-der"}}
                ]
              }},
              {{
                "id": "i-totp-only",
                "title": "SHA256 Token",
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "sha256", "digits": 8, "period": 60, "issuer": "CorpSSO"}}
                ]
              }},
              {{
                "id": "i-api",
                "title": "OpenAI Key",
                "credentials": [
                  {{"type": "api-key", "username": {{"value": "org-1"}}, "key": {{"value": "sk-proj-xyz"}}, "keyType": {{"value": "OpenAI"}}}}
                ]
              }},
              {{
                "id": "i-ssh",
                "title": "Deploy SSH",
                "credentials": [
                  {{"type": "ssh-key", "privateKey": {{"value": "-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n-----END OPENSSH PRIVATE KEY-----"}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let reg = MigrationRegistry::default();
    let preview = reg.parse_for_provider("cxf", "spec.cxf", cxf.as_bytes()).unwrap();
    // B2: mixed `i-mix` (api-key + basic-auth + passkey) splits its passkey into a standalone Passkey Login -> 5 items.
    assert_eq!(preview.summary.total_items, 5);
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("invalid_passkey_skipped:Example Mixed:")));

    // 1. Mixed item: basic-auth username wins; api-key does NOT replace password; passkey splits cleanly (`B2`).
    let mix = preview.items.iter().find(|i| i.source_id == "i-mix").unwrap();
    assert_eq!(mix.source_vault, "Eng");
    assert_eq!(mix.item_kind, "login");
    assert_eq!(mix.username, "real@example.com");
    assert_eq!(mix.password, "LoginPass!1");
    assert!(mix.passkeys.is_empty());
    assert!(mix.sections[0].fields.iter().any(|f| f.value == "sk-secret-api-999"));
    let mix_pk = preview.items.iter().find(|i| i.source_id.starts_with("i-mix:")).unwrap();
    assert_eq!(mix_pk.item_kind, "login");
    assert_eq!(mix_pk.username, "nick");
    assert_eq!(mix_pk.passkeys.len(), 1);

    // 2. TOTP-only item preserved with non-default SHA-256 / 8 digits / 60s parameters
    let totp_only = preview.items.iter().find(|i| i.source_id == "i-totp-only").unwrap();
    assert!(totp_only.totp_secret.starts_with("otpauth://totp/"));
    assert!(totp_only.totp_secret.contains("algorithm=SHA256"));
    assert!(totp_only.totp_secret.contains("digits=8"));
    assert!(totp_only.totp_secret.contains("period=60"));

    // 3. API Key keeps real keyType ("OpenAI"), not discriminator "api-key"
    let api = preview.items.iter().find(|i| i.source_id == "i-api").unwrap();
    assert_eq!(api.item_kind, "apiCredential");
    assert_eq!(api.dev_meta.provider, "OpenAI");
    assert_eq!(api.password, "sk-proj-xyz");

    // 4. Hostless SSH key maps to secureNote preserving private key
    let ssh = preview.items.iter().find(|i| i.source_id == "i-ssh").unwrap();
    assert_eq!(ssh.item_kind, "secureNote");
    assert!(ssh.sections[0].fields.iter().any(|f| f.value.contains("BEGIN OPENSSH PRIVATE KEY")));

    // 5. Server & Database roundtrip through CXF export -> import
    let mut srv_meta = MigratedDevMeta::default();
    srv_meta.host = "10.0.0.8".to_string();
    srv_meta.port = "2222".to_string();
    srv_meta.jump_host = "jump.internal".to_string();
    let mut db_meta = MigratedDevMeta::default();
    db_meta.db_engine = "PostgreSQL".to_string();
    db_meta.host = "db.internal".to_string();
    db_meta.port = "5432".to_string();
    db_meta.database_name = "orders".to_string();
    db_meta.ssl_mode = "require".to_string();
    let server_db = vec![
        MigratedVaultItem {
            source_id: "srv-1".to_string(),
            source_vault: "Ops".to_string(),
            source_category: "Server".to_string(),
            item_kind: "server".to_string(),
            title: "Prod Bastion".to_string(),
            domains: Vec::new(),
            username: "ubuntu".to_string(),
            password: "ssh-pw-99".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: srv_meta,
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "db-1".to_string(),
            source_vault: "Ops".to_string(),
            source_category: "Database".to_string(),
            item_kind: "database".to_string(),
            title: "Orders PG".to_string(),
            domains: Vec::new(),
            username: "pgadmin".to_string(),
            password: "pg-secret-88".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: db_meta,
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        totp_only.clone(),
    ];
    let exported = providers::cxf::export_items_to_cxf_json("Keyfold", &server_db, 1765900100);
    assert!(exported.contains("\"algorithm\":\"sha256\""));
    assert!(exported.contains("\"digits\":8"));
    assert!(exported.contains("\"period\":60"));
    let re = reg.parse_for_provider("cxf", "ops.cxf", exported.as_bytes()).unwrap();
    assert_eq!(re.summary.total_items, 3);
    assert_eq!(re.items[0].item_kind, "server");
    assert_eq!(re.items[0].password, "ssh-pw-99");
    assert_eq!(re.items[0].dev_meta.host, "10.0.0.8");
    assert_eq!(re.items[0].dev_meta.port, "2222");
    assert_eq!(re.items[1].item_kind, "database");
    assert_eq!(re.items[1].password, "pg-secret-88");
    assert_eq!(re.items[1].dev_meta.database_name, "orders");
    assert_eq!(re.items[2].totp_secret, totp_only.totp_secret);
}

#[test]
fn apple_csv_second_password_column_made_of_spaces_is_reported() {
    let reg = MigrationRegistry::default();
    let parse = |csv: &str| {
        reg.parse_for_provider("apple_passwords", "Passwords.csv", csv.as_bytes())
            .unwrap()
    };
    let spare = parse("Title,URL,Username,Password,Password\nSite,https://example.com,alice,current,\"   \"\n");
    assert_eq!(spare.items[0].password, "current");
    assert!(
        spare.summary.warnings.iter().any(|w| w == "retained_values:duplicate_password_column:Site"),
        "{:?}",
        spare.summary.warnings
    );
    // An empty second column, or spaces in a column that is not a password, are not reported.
    let empty = parse("Title,URL,Username,Password,Password,Extra\nSite,https://example.com,alice,current,,\"  \"\n");
    assert!(empty.summary.warnings.is_empty(), "{:?}", empty.summary.warnings);
}

#[test]
fn an_address_holding_a_token_is_stored_whole_whichever_source_it_comes_from() {
    const URL: &str = "https://example.com/session?access_token=unique-token";
    let reg = MigrationRegistry::default();
    let kept_whole = |provider: &str, file: &str, body: String| {
        let preview = reg.parse_for_provider(provider, file, body.as_bytes()).unwrap();
        let item = &preview.items[0];
        assert_eq!(item.domains, vec!["example.com".to_string()], "{provider}");
        let whole: Vec<(&str, &str)> = item
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .filter(|f| f.value == URL)
            .map(|f| (f.field_type.as_str(), f.label.as_str()))
            .collect();
        assert_eq!(whole, [("password", "Original URL")], "{provider}");
    };
    kept_whole(
        "cxf",
        "tokens.cxf",
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Site","scope":{{"urls":["{URL}"],"androidApps":[]}},
"credentials":[{{"type":"basic-auth","username":{{"fieldType":"string","value":"alice"}},"password":{{"fieldType":"concealed-string","value":"pw"}}}}]}}]}}]}}"#
        ),
    );
    kept_whole(
        "apple_passwords",
        "Passwords.csv",
        format!("Title,URL,Username,Password\nSite,{URL},alice,pw\n"),
    );
    kept_whole(
        "onepassword",
        "1Password.csv",
        format!("Title,Url,Username,Password\nSite,{URL},alice,pw\n"),
    );
}

/// `(type, label, value)` of every field of an item.
fn fields_of(item: &MigratedVaultItem) -> Vec<(&str, &str, &str)> {
    item.sections
        .iter()
        .flat_map(|s| &s.fields)
        .map(|f| (f.field_type.as_str(), f.label.as_str(), f.value.as_str()))
        .collect()
}

#[test]
fn onepassword_addresses_keep_their_credentials_and_are_not_cut_inside_a_query() {
    let reg = MigrationRegistry::default();
    let csv = "Title,Url,Username,Password\n\
Userinfo,https://alice:token@example.com/login,alice,pw\n\
Comma,\"https://example.com/login?token=abc,evil.example\",alice,pw\n\
List,\"https://a.example, b.example\",alice,pw\n";
    let preview = reg.parse_for_provider("onepassword", "1Password.csv", csv.as_bytes()).unwrap();

    let userinfo = &preview.items[0];
    assert_eq!(userinfo.domains, ["example.com"]);
    assert_eq!(
        fields_of(userinfo),
        [("password", "URL Credentials", "https://alice:token@example.com/login")]
    );
    assert!(
        preview.summary.warnings.iter().any(|w| w == "url_embedded_userinfo:Userinfo"),
        "{:?}",
        preview.summary.warnings
    );

    let comma = &preview.items[1];
    assert_eq!(comma.domains, ["example.com"], "a name inside a query is not a site to fill on");
    assert_eq!(
        fields_of(comma),
        [("password", "Original URL", "https://example.com/login?token=abc,evil.example")]
    );

    let list = &preview.items[2];
    assert_eq!(list.domains, ["a.example", "b.example"]);
    assert!(fields_of(list).is_empty());

    // The same holds for the structured exports.
    let op = r#"{"id":"x1","title":"Cli","category":"LOGIN","urls":[
        {"primary":true,"href":"https://bob:secret@example.org/"},
        {"href":"https://example.org/sso?ticket=t1,other.example"}],
        "fields":[{"id":"username","type":"STRING","purpose":"USERNAME","value":"bob"},
                  {"id":"password","type":"CONCEALED","purpose":"PASSWORD","value":"pw"}]}"#;
    let preview = reg.parse_for_provider("onepassword", "item.json", op.as_bytes()).unwrap();
    let cli = &preview.items[0];
    assert_eq!(cli.domains, ["example.org"]);
    assert_eq!(
        fields_of(cli),
        [
            ("password", "URL Credentials", "https://bob:secret@example.org/"),
            ("password", "Original URL", "https://example.org/sso?ticket=t1,other.example"),
        ]
    );
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("url_embedded_userinfo:")));
}

#[test]
fn what_an_address_says_besides_its_site_stays_protected_and_with_its_own_login() {
    let reg = MigrationRegistry::default();
    let basic = |user: &str, urls: &str| {
        let secrets = if user.is_empty() {
            String::new()
        } else {
            format!(
                r#""username":{{"fieldType":"string","value":"{user}"}},"password":{{"fieldType":"concealed-string","value":"pw-{user}"}},"#
            )
        };
        format!(r#"{{"type":"basic-auth",{secrets}"urls":[{urls}]}}"#)
    };
    let cxf = |creds: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Site","credentials":[{creds}]}}]}}]}}"#
        )
    };

    // B2: One CXF item = one primary account; extra `basic-auth` stays on the primary item as
    // protected fields without widening primary `domains` or leaking query tokens in the clear.
    let two = cxf(&format!(
        "{},{}",
        basic("alice", r#""https://one.example/s?token=alice-token""#),
        basic("bob", r#""https://two.example/s?token=bob-token""#)
    ));
    let preview = reg.parse_for_provider("cxf", "two.cxf", two.as_bytes()).unwrap();
    assert_eq!(preview.items.len(), 1, "{:?}", preview.summary.warnings);
    let item = &preview.items[0];
    assert_eq!(item.username, "alice");
    assert_eq!(item.domains, ["one.example"]);
    let fields = fields_of(item);
    assert!(fields.contains(&("password", "Original URL", "https://one.example/s?token=alice-token")), "{fields:?}");
    assert!(fields.contains(&("password", "Original URL", "https://two.example/s?token=bob-token")), "{fields:?}");
    assert!(fields.contains(&("password", "Additional Login 2 Username", "bob")), "{fields:?}");
    assert!(fields.contains(&("password", "Additional Login 2 Password", "pw-bob")), "{fields:?}");
    assert!(fields.contains(&("password", "Additional Login 2 URL", "https://two.example/s")), "{fields:?}");
    assert!(
        fields.iter().all(|(kind, _, value)| *kind == "password" || !value.contains("token=")),
        "query tokens must never appear in cleartext fields: {fields:?}"
    );

    // An address of another host that comes with no login of its own is shown without its
    // query, and kept whole in a protected field.
    let placeholder = cxf(&format!(
        "{},{}",
        basic("alice", r#""https://one.example/login""#),
        basic("", r#""https://other.example/hook?key=hook-secret""#)
    ));
    let preview = reg.parse_for_provider("cxf", "placeholder.cxf", placeholder.as_bytes()).unwrap();
    assert_eq!(preview.items.len(), 1);
    assert_eq!(preview.items[0].domains, ["one.example"]);
    assert_eq!(
        fields_of(&preview.items[0]),
        [
            ("password", "Original URL", "https://other.example/hook?key=hook-secret"),
            ("url", "Additional URL", "https://other.example/hook"),
        ]
    );
    for item in &preview.items {
        assert!(
            fields_of(item).iter().all(|(kind, _, value)| *kind == "password" || !value.contains("secret")),
            "a token is never in a field shown in the clear"
        );
    }
}

#[test]
fn every_address_a_source_gives_is_kept_before_it_is_read() {
    let reg = MigrationRegistry::default();
    let has_userinfo_warning =
        |preview: &MigrationPreview| preview.summary.warnings.iter().any(|w| w.starts_with("url_embedded_userinfo:"));

    // 1Password, structured: two addresses in one value, the password in the second.
    let op = r#"{"id":"x1","title":"Cli","category":"LOGIN","urls":[
        {"primary":true,"href":"https://a.example/login\nhttps://alice:secret@b.example/"}],
        "fields":[{"id":"username","type":"STRING","purpose":"USERNAME","value":"alice"},
                  {"id":"password","type":"CONCEALED","purpose":"PASSWORD","value":"pw"}]}"#;
    let preview = reg.parse_for_provider("onepassword", "item.json", op.as_bytes()).unwrap();
    assert_eq!(preview.items[0].domains, ["a.example", "b.example"]);
    assert_eq!(fields_of(&preview.items[0]), [("password", "URL Credentials", "https://alice:secret@b.example/")]);
    assert!(has_userinfo_warning(&preview));

    // 1Password, a server whose only address is a field that is read for its host.
    let pux = r#"{"accounts":[{"vaults":[{"attrs":{"name":"P"},"items":[{"uuid":"srv1","categoryUuid":"110",
        "overview":{"title":"Srv"},"details":{"sections":[{"title":"","fields":[
        {"id":"url","title":"URL","value":{"string":"https://alice:secret@srv.example/?token=x"}}]}]}}]}]}]}"#;
    let preview = reg.parse_for_provider("onepassword", "export.data.json", pux.as_bytes()).unwrap();
    let server = &preview.items[0];
    assert_eq!((server.item_kind.as_str(), server.dev_meta.host.as_str()), ("server", "srv.example"));
    assert_eq!(
        fields_of(server),
        [("password", "URL Credentials", "https://alice:secret@srv.example/?token=x")]
    );
    assert!(has_userinfo_warning(&preview));

    // 1Password CSV: what stands in front of a host is never part of the host that is shown.
    let csv = "Title,Url,Username,Password,Type\nSrv,token@server.example,root,pw,Server\n";
    let preview = reg.parse_for_provider("onepassword", "1Password.csv", csv.as_bytes()).unwrap();
    let server = &preview.items[0];
    assert_eq!(server.dev_meta.host, "server.example");
    assert!(!server.title.contains("token"), "{}", server.title);
    assert_eq!(fields_of(server), [("password", "URL Credentials", "token@server.example")]);

    // Apple CSV: a cell of two lines is two addresses.
    let apple = "Title,URL,Username,Password,Notes,OTPAuth\n\
Two,\"https://a.example/login\nhttps://alice:secret@b.example/\",alice,pw,,\n";
    let preview = reg.parse_for_provider("apple_passwords", "Passwords.csv", apple.as_bytes()).unwrap();
    assert_eq!(preview.items[0].domains, ["a.example", "b.example"]);
    assert_eq!(fields_of(&preview.items[0]), [("password", "URL Credentials", "https://alice:secret@b.example/")]);
    assert!(has_userinfo_warning(&preview));
}

#[test]
fn what_belongs_to_one_account_of_an_item_goes_with_that_account() {
    let reg = MigrationRegistry::default();
    let cxf = |scope: &str, creds: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Site","scope":{{"urls":[{scope}]}},"credentials":[{creds}]}}]}}]}}"#
        )
    };
    let alice = r#"{"type":"basic-auth","username":{"fieldType":"string","value":"alice"},
        "password":{"fieldType":"concealed-string","value":"pw-alice"},"urls":["https://a.example/"]}"#;

    // B2: One CXF item = one primary login; extra `basic-auth` credentials and their protected
    // URLs / concealed usernames stay protected on the same item without splitting or widening domains.
    let bob = r#"{"type":"basic-auth","username":{"fieldType":"string","value":"bob"},
        "password":{"fieldType":"concealed-string","value":"pw-bob"},"urls":["https://b.example/?token=bob-token"]}"#;
    let doc = cxf(r#""https://a.example/","https://b.example/?token=bob-token""#, &format!("{alice},{bob}"));
    let preview = reg.parse_for_provider("cxf", "union.cxf", doc.as_bytes()).unwrap();
    assert_eq!(preview.items.len(), 1, "{:?}", preview.summary.warnings);
    let primary = &preview.items[0];
    assert_eq!(primary.password, "pw-alice");
    let fields = fields_of(primary);
    assert!(fields.contains(&("password", "Original URL", "https://b.example/?token=bob-token")), "{fields:?}");
    assert!(fields.contains(&("password", "Additional Login 2 Password", "pw-bob")), "{fields:?}");

    // A user name the source marks as protected stays protected on the item (`B2`).
    let bob = r#"{"type":"basic-auth","username":{"fieldType":"concealed-string","value":"bob-hidden"},
        "password":{"fieldType":"concealed-string","value":"pw-bob"},"urls":["https://b.example/"]}"#;
    let doc = cxf(r#""https://a.example/""#, &format!("{alice},{bob}"));
    let preview = reg.parse_for_provider("cxf", "protected.cxf", doc.as_bytes()).unwrap();
    assert_eq!(preview.items.len(), 1, "{:?}", preview.summary.warnings);
    assert_eq!(preview.items[0].domains, ["a.example"]);
    let fields = fields_of(&preview.items[0]);
    assert!(fields.contains(&("password", "Username (Protected)", "bob-hidden")), "{fields:?}");
    assert!(fields.contains(&("password", "Additional Login 2 Password", "pw-bob")), "{fields:?}");

    // An address that comes with no account and names no valid site is kept all the same.
    let placeholder = r#"{"type":"basic-auth","urls":["//carol:secret@other.example/login"]}"#;
    let doc = cxf(r#""https://a.example/""#, &format!("{alice},{placeholder}"));
    let preview = reg.parse_for_provider("cxf", "placeholder.cxf", doc.as_bytes()).unwrap();
    assert_eq!(preview.items.len(), 1);
    assert!(
        fields_of(&preview.items[0]).contains(&("password", "URL Credentials", "//carol:secret@other.example/login")),
        "{:?}",
        fields_of(&preview.items[0])
    );
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("url_embedded_userinfo:")));

    // A one-time code whose URI names one account while the credential names another: the
    // credential's names are used, and the URI's are kept beside them.
    let totp = r#"{"type":"totp","secret":"otpauth://totp/Acme:Alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme",
        "issuer":"Beta","username":"Bob"}"#;
    let doc = cxf(r#""https://a.example/""#, &format!("{alice},{totp}"));
    let preview = reg.parse_for_provider("cxf", "totp.cxf", doc.as_bytes()).unwrap();
    let item = &preview.items[0];
    assert!(item.totp_secret.contains("issuer=Beta"), "{}", item.totp_secret);
    let fields = fields_of(item);
    assert!(fields.contains(&("text", "OTP Issuer", "Acme")), "{fields:?}");
    assert!(fields.contains(&("text", "OTP Account", "Alice")), "{fields:?}");
}

#[test]
fn every_account_of_an_item_takes_all_that_is_its_own() {
    let reg = MigrationRegistry::default();
    let cxf = |scope: &str, creds: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Site","scope":{{"urls":[{scope}]}},"credentials":[{creds}]}}]}}]}}"#
        )
    };
    let basic = |user: &str, more: &str, urls: &str| {
        format!(
            r#"{{"type":"basic-auth","username":{{"fieldType":"string","value":"{user}"}},
"password":{{"fieldType":"concealed-string","value":"pw-{user}"}},{more}"urls":[{urls}]}}"#
        )
    };
    let alice = basic("alice", "", r#""https://a.example/""#);
    let parse = |doc: String| reg.parse_for_provider("cxf", "doc.cxf", doc.as_bytes()).unwrap();
    let login = |preview: &MigrationPreview, user: &str| {
        preview.items.iter().find(|i| i.password == format!("pw-{user}")).cloned().unwrap()
    };

    // B2: Additional `basic-auth` credentials stay on the primary item without widening
    // primary `domains`; their multiline URLs, protected tokens, extra audit members, and
    // concealed usernames are all preserved as fields.
    let bob = basic("bob", "", r#""https://b.example/\nhttps://c.example/""#);
    let preview = parse(cxf(r#""https://a.example/""#, &format!("{alice},{bob}")));
    assert_eq!(preview.items.len(), 1);
    let alice_item = login(&preview, "alice");
    assert_eq!(alice_item.domains, ["a.example"]);
    let f = fields_of(&alice_item);
    assert!(f.contains(&("password", "Additional Login 2 URL", "https://b.example/")), "{f:?}");
    assert!(f.contains(&("password", "Additional Login 2 URL", "https://c.example/")), "{f:?}");

    let bob = basic("bob", r#""recoveryCode":"bob-recovery","#, r#""https://b.example/?token=bob""#);
    let preview = parse(cxf(r#""https://a.example/""#, &format!("{alice},{bob}")));
    assert_eq!(preview.items.len(), 1);
    let alice_item = login(&preview, "alice");
    let f = fields_of(&alice_item);
    assert!(f.contains(&("password", "Original URL", "https://b.example/?token=bob")), "{f:?}");
    assert!(f.iter().any(|(_, _, value)| *value == "bob-recovery"), "{f:?}");

    let carol = r#"{"type":"basic-auth","username":{"fieldType":"concealed-string","value":"carol-hidden"},
        "urls":["https://c.example/"]}"#;
    let preview = parse(cxf(r#""https://a.example/""#, &format!("{alice},{carol}")));
    assert_eq!(preview.items.len(), 1, "{:?}", preview.summary.warnings);
    assert_eq!(login(&preview, "alice").domains, ["a.example"]);
    assert!(fields_of(&login(&preview, "alice")).contains(&("password", "Username (Protected)", "carol-hidden")));

    // Passkeys of two sites and nothing else: the token in the address of the second site
    // goes with the second site's login.
    let passkey = |rp: &str, user: &str| {
        let created = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
        format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"{rp}","username":"{user}","userHandle":"{}","key":"{}"}}"#,
            base64url_encode(&created.credential_id),
            base64url_encode(user.as_bytes()),
            base64url_encode(created.private_key_pkcs8.as_der())
        )
    };
    let preview = parse(cxf(
        r#""https://a.example/","https://b.example/?token=bob""#,
        &format!("{},{}", passkey("a.example", "alice"), passkey("b.example", "bob")),
    ));
    assert_eq!(preview.items.len(), 2, "{:?}", preview.summary.warnings);
    let of_rp = |rp: &str| preview.items.iter().find(|i| i.passkeys.iter().any(|pk| pk.rp_id == rp)).unwrap();
    assert!(fields_of(of_rp("a.example")).is_empty(), "{:?}", fields_of(of_rp("a.example")));
    assert_eq!(
        fields_of(of_rp("b.example")),
        [("password", "Original URL", "https://b.example/?token=bob")]
    );
}

#[test]
fn what_a_field_says_is_shown_only_as_far_as_it_may_be() {
    let reg = MigrationRegistry::default();
    let cxf = |creds: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Box","credentials":[{creds}]}}]}}]}}"#
        )
    };
    // A host given as a whole address, password and all, in the group our own export uses.
    let doc = cxf(
        r#"{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
        {"label":"Host","fieldType":"string","value":"https://alice:secret@srv.example/?token=t"},
        {"label":"Port","fieldType":"string","value":"22"}]}"#,
    );
    let preview = reg.parse_for_provider("cxf", "server.cxf", doc.as_bytes()).unwrap();
    let server = &preview.items[0];
    assert_eq!((server.item_kind.as_str(), server.dev_meta.host.as_str()), ("server", "https://srv.example/"));
    assert!(!server.title.contains("secret"), "{}", server.title);
    let fields = fields_of(server);
    assert!(
        fields.contains(&("password", "URL Credentials", "https://alice:secret@srv.example/?token=t")),
        "{fields:?}"
    );
    assert!(fields.iter().all(|(kind, _, value)| *kind == "password" || !value.contains("secret")), "{fields:?}");
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("url_embedded_userinfo:")));

    // A field whose value says of itself that it is concealed is stored protected.
    let doc = cxf(
        r#"{"type":"basic-auth","username":{"fieldType":"string","value":"alice"},
        "password":{"fieldType":"concealed-string","value":"pw"}},
        {"type":"custom-fields","label":"More","fields":[
        {"label":"PIN","value":{"fieldType":"concealed-string","value":"1234"}},
        {"label":"Hint","value":{"fieldType":"string","value":"blue"}}]}"#,
    );
    let preview = reg.parse_for_provider("cxf", "pin.cxf", doc.as_bytes()).unwrap();
    let fields = fields_of(&preview.items[0]);
    assert!(fields.contains(&("password", "PIN", "1234")), "{fields:?}");
    assert!(fields.contains(&("text", "Hint", "blue")), "{fields:?}");

    // An API endpoint of two lines with a password in the second.
    let doc = cxf(
        r#"{"type":"api-key","key":{"value":"sk-1"},
        "url":{"value":"https://a.example/path\nhttps://bob:secret@b.example/"}}"#,
    );
    let preview = reg.parse_for_provider("cxf", "api.cxf", doc.as_bytes()).unwrap();
    let api = &preview.items[0];
    assert!(!api.dev_meta.endpoint.contains("secret"), "{}", api.dev_meta.endpoint);
    assert!(fields_of(api).iter().any(|(kind, _, value)| *kind == "password" && value.contains("bob:secret@")));
}

#[test]
fn what_names_an_account_of_an_item_goes_with_that_account() {
    let reg = MigrationRegistry::default();
    let cxf = |scope: &str, creds: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Site","scope":{{"urls":[{scope}]}},"credentials":[{creds}]}}]}}]}}"#
        )
    };
    let basic = |user: &str, urls: &str| {
        format!(
            r#"{{"type":"basic-auth","username":{{"fieldType":"string","value":"{user}"}},
"password":{{"fieldType":"concealed-string","value":"pw-{user}"}},"urls":[{urls}]}}"#
        )
    };
    let passkey = |rp: &str, user: &str| {
        let created = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
        format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"{rp}","username":"{user}","userHandle":"{}","key":"{}"}}"#,
            base64url_encode(&created.credential_id),
            base64url_encode(user.as_bytes()),
            base64url_encode(created.private_key_pkcs8.as_der())
        )
    };
    let totp = |user: &str| {
        format!(r#"{{"type":"totp","secret":"JBSWY3DPEHPK3PXP","username":"{user}","issuer":"Site"}}"#)
    };
    let parse = |doc: String| reg.parse_for_provider("cxf", "doc.cxf", doc.as_bytes()).unwrap();
    let login = |preview: &MigrationPreview, user: &str| {
        preview.items.iter().find(|i| i.password == format!("pw-{user}")).cloned().unwrap()
    };
    let alice = basic("alice", r#""https://a.example/""#);
    let bob_ab = basic("bob", r#""https://a.example/","https://b.example/""#);
    let bob_b = basic("bob", r#""https://b.example/""#);

    // B2: One primary account per CXF item; TOTP stays on the primary item, while passkeys for
    // other accounts or other RPs isolate into standalone Passkey Logins.
    let preview = parse(cxf(
        r#""https://a.example/""#,
        &format!("{alice},{}", passkey("b.example", "bob")),
    ));
    assert_eq!(preview.items.len(), 2, "{:?}", preview.summary.warnings);
    assert!(login(&preview, "alice").passkeys.is_empty());
    let bob_pk = preview.items.iter().find(|i| i.domains == ["b.example"]).unwrap();
    assert_eq!((bob_pk.username.as_str(), bob_pk.passkeys.len()), ("bob", 1));

    // A passkey that names the item's own account on its own site stays with it.
    let preview = parse(cxf(
        r#""https://a.example/""#,
        &format!("{alice},{}", passkey("a.example", "alice")),
    ));
    assert_eq!(preview.items.len(), 1);
    assert_eq!(login(&preview, "alice").passkeys.len(), 1);

    // TOTP stays with the primary item (`B2`).
    let preview = parse(cxf(r#""https://a.example/""#, &format!("{alice},{bob_b},{}", totp("bob"))));
    assert_eq!(preview.items.len(), 1);
    assert!(!login(&preview, "alice").totp_secret.is_empty());

    // An account whose only user name is a protected one is an account: a passkey of another
    // user on another site does not make the item a login of that user.
    let hidden_alice = r#"{"type":"basic-auth","username":{"fieldType":"concealed-string","value":"alice-hidden"},
        "urls":["https://a.example/"]}"#;
    let preview = parse(cxf(r#""https://a.example/""#, &format!("{hidden_alice},{}", passkey("b.example", "bob"))));
    assert_eq!(preview.items.len(), 2, "{:?}", preview.summary.warnings);
    let own = preview.items.iter().find(|i| i.domains == ["a.example"]).unwrap();
    assert!(own.passkeys.is_empty() && own.username.is_empty());
    assert_eq!(fields_of(own), [("password", "Username (Protected)", "alice-hidden")]);
    let split = preview.items.iter().find(|i| i.domains == ["b.example"]).unwrap();
    assert_eq!((split.username.as_str(), split.passkeys.len()), ("bob", 1));
    assert!(fields_of(split).is_empty());

    // Passkey-only item with two accounts on different sites hands an item-level address with
    // query token to the sole passkey account for that site, and scales cleanly with many URLs.
    let sites: Vec<String> = (0..1000).map(|n| format!("s{n}.b.example")).collect();
    let scope = sites.iter().map(|s| format!(r#""https://{s}/?t={s}""#)).collect::<Vec<_>>().join(",");
    let started = std::time::Instant::now();
    let preview = parse(cxf(
        &format!(r#""https://a.example/",{scope}"#),
        &format!("{},{}", passkey("a.example", "alice"), passkey("b.example", "bob")),
    ));
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "{:?}", started.elapsed());
    assert_eq!(preview.items.len(), 2);
    let pk_a = preview.items.iter().find(|i| i.username == "alice").unwrap();
    let pk_b = preview.items.iter().find(|i| i.username == "bob").unwrap();
    assert!(fields_of(pk_a).is_empty());
    assert_eq!(fields_of(pk_b).len(), sites.len());
    let _ = bob_ab;
}

#[test]
fn a_credential_keeps_nothing_it_must_not_and_leaves_nothing_when_refused() {
    let reg = MigrationRegistry::default();
    let cxf = |creds: &str| {
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"x.example","exporterDisplayName":"X","timestamp":1,
"accounts":[{{"id":"a","username":"u","email":"u@x.example","collections":[],"items":[
{{"id":"it","title":"Box","credentials":[{creds}]}}]}}]}}"#
        )
    };
    let parse = |doc: String| reg.parse_for_provider("cxf", "doc.cxf", doc.as_bytes()).unwrap();
    let basic = r#"{"type":"basic-auth","username":{"fieldType":"string","value":"alice"},
        "password":{"fieldType":"concealed-string","value":"pw"},"urls":["https://a.example/"]}"#;
    let created = keyfold_crypto::create_passkey_credential("a.example", true).unwrap();
    let (cred_id, key) = (
        base64url_encode(&created.credential_id),
        base64url_encode(created.private_key_pkcs8.as_der()),
    );
    let pem = "-----BEGIN PRIVATE KEY-----\\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\\n-----END PRIVATE KEY-----";

    // A passkey whose key is in its place and whose display name holds a private key as
    // well is refused whole: nothing of that text is stored or shown.
    for member in ["userDisplayName", "username"] {
        let passkey = format!(
            r#"{{"type":"passkey","credentialId":"{cred_id}","rpId":"a.example","userHandle":"YQ","key":"{key}","{member}":"{pem}"}}"#
        );
        let preview = parse(cxf(&format!("{basic},{passkey}")));
        let item = &preview.items[0];
        assert!(item.passkeys.is_empty(), "{member}");
        assert!(!format!("{:?}", fields_of(item)).contains("BEGIN PRIVATE KEY"), "{member}");
        assert!(
            preview.summary.warnings.iter().any(|w| w.ends_with(":private_key_outside_key_member")),
            "{member}: {:?}",
            preview.summary.warnings
        );
    }
    // The same passkey without it is taken.
    let passkey = format!(
        r#"{{"type":"passkey","credentialId":"{cred_id}","rpId":"a.example","userHandle":"YQ","key":"{key}","userDisplayName":"Alice"}}"#
    );
    assert_eq!(parse(cxf(&format!("{basic},{passkey}"))).items[0].passkeys.len(), 1);

    // A passkey that is refused leaves nothing behind, also not what sat beside it in its
    // wrapper; the warnings say that something was not taken.
    let wrapped = r#"{"passkey":{"_0":{"credentialId":"YmFk","rpId":"a.example","userHandle":"YQ","key":"invalid"},
        "recoveryCode":"wrapper-recovery"}}"#;
    let preview = parse(cxf(&format!("{basic},{wrapped}")));
    let item = &preview.items[0];
    assert!(item.passkeys.is_empty());
    assert!(!format!("{:?}", fields_of(item)).contains("wrapper-recovery"), "{:?}", fields_of(item));
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("invalid_passkey_skipped:")));

    // A Secure Note group beside a real login goes back into its section. Its password says
    // of itself that it is concealed (the field around it says "string"): it stays protected.
    let note_group = r#"{"type":"custom-fields","id":"keyfold.meta.note","label":"Keyfold Secure Note","fields":[
        {"label":"password","fieldType":"string","value":{"fieldType":"concealed-string","value":"note-secret"}}]}"#;
    let preview = parse(cxf(&format!("{basic},{note_group}")));
    let item = &preview.items[0];
    assert_eq!(item.item_kind, "login");
    let fields = fields_of(item);
    assert!(fields.contains(&("password", "password", "note-secret")), "{fields:?}");

    // A second host of a Server group does not get the host's place. It is shown in the
    // clear like the first, so it holds what may be shown; the rest of it is kept whole.
    let server = r#"{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
        {"label":"Host","fieldType":"string","value":"a.example"},
        {"label":"Host","fieldType":"string","value":"https://alice:secret@b.example/?token=t"},
        {"label":"JumpHost","fieldType":"string","value":"ssh://ops:hunter2@jump.example:22/?token=j"}]}"#;
    let preview = parse(cxf(server));
    let item = &preview.items[0];
    assert_eq!((item.item_kind.as_str(), item.dev_meta.host.as_str()), ("server", "a.example"));
    // The jump host keeps the user it is reached as, and loses the password and the token.
    assert_eq!(item.dev_meta.jump_host, "ssh://ops@jump.example:22/");
    let fields = fields_of(item);
    for secret in ["secret", "token=t", "hunter2", "token=j"] {
        assert!(
            fields.iter().all(|(kind, _, value)| *kind == "password" || !value.contains(secret)),
            "{secret}: {fields:?}"
        );
    }
    assert!(fields.contains(&("text", "Host", "https://b.example/")), "{fields:?}");
    assert!(fields.contains(&("password", "URL Credentials", "https://alice:secret@b.example/?token=t")), "{fields:?}");
    assert!(
        fields.contains(&("password", "URL Credentials", "ssh://ops:hunter2@jump.example:22/?token=j")),
        "{fields:?}"
    );
    // A jump host written the usual way is left as it is.
    let plain = r#"{"type":"custom-fields","id":"keyfold.meta.server","label":"Keyfold Server","fields":[
        {"label":"Host","fieldType":"string","value":"a.example"},
        {"label":"JumpHost","fieldType":"string","value":"ops@jump.example:22"}]}"#;
    let preview = parse(cxf(plain));
    assert_eq!(preview.items[0].dev_meta.jump_host, "ops@jump.example:22");
    assert!(fields_of(&preview.items[0]).iter().all(|(kind, _, _)| *kind != "password"));

    // On the way out an address field with a password in it is a concealed one, so reading
    // the file back (here or elsewhere) does not show it as text.
    let mut item = MigratedVaultItem::default();
    item.item_kind = "login".into();
    item.title = "Out".into();
    item.domains = vec!["a.example".into()];
    item.username = "alice".into();
    item.password = "pw".into();
    let field = |label: &str, value: &str| MigratedExtraField {
        field_type: "url".into(),
        label: label.into(),
        value: value.into(),
        region: String::new(),
        postal: String::new(),
        ..Default::default()
    };
    item.sections = vec![MigratedFieldSection {
        name: String::new(),
        fields: vec![field("Admin", "https://root:hunter2@admin.example/"), field("Docs", "https://docs.example/")],
    }];
    let exported = providers::cxf::export_items_to_cxf_json("Keyfold", &[item], 1765800001);
    let back = reg.parse_for_provider("cxf", "keyfold.cxf", exported.as_bytes()).unwrap();
    let fields = fields_of(&back.items[0]);
    assert!(fields.contains(&("password", "Admin", "https://root:hunter2@admin.example/")), "{fields:?}");
    assert!(fields.iter().any(|(kind, label, _)| *kind != "password" && *label == "Docs"), "{fields:?}");
}

#[test]
fn an_address_that_names_no_site_is_kept_whole() {
    let reg = MigrationRegistry::default();
    // The row has nothing but this address and a password: before, it was imported under a
    // made-up title and the address was gone.
    let csv = "Title,Url,Username,Password\n,//vault.example/reset/abc,,pw\nOk,https://ok.example/,bob,pw2\n";
    let preview = reg.parse_for_provider("onepassword", "1Password.csv", csv.as_bytes()).unwrap();
    let row = preview.items.iter().find(|i| i.password == "pw").unwrap();
    assert_eq!(fields_of(row), [("password", "Original URL", "//vault.example/reset/abc")]);
    let ok = preview.items.iter().find(|i| i.password == "pw2").unwrap();
    assert!(fields_of(ok).is_empty());
}

#[test]
fn apple_passwords_csv_imports_logins_and_totp() {
    let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
GitHub,https://github.com/login,dev@acme.io,\"  Secret!123 \",Work account,otpauth://totp/GitHub:dev@acme.io?secret=JBSWY3DPEHPK3PXP\n\
Bank,https://bank.example,alice,pw,SHA256 OTP,otpauth://totp/Example%20Bank?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60&issuer=Example%20Bank\n\
BadOtp,https://bad.example,bob,pw2,Invalid OTP,not-a-valid-otp\n";
    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider("apple_passwords", "Passwords.csv", csv.as_bytes())
        .unwrap();
    assert_eq!(preview.detected_format, "apple_passwords_csv");
    assert_eq!(preview.summary.total_items, 3);
    assert_eq!(preview.items[0].password, "  Secret!123 ");
    assert_eq!(preview.summary.totp_count, 2);
    assert_eq!(preview.items[0].domains, vec!["github.com".to_string()]);
    assert!(preview.items[0].totp_secret.contains("secret=JBSWY3DPEHPK3PXP"));
    assert!(preview.items[0].totp_secret.contains("issuer=GitHub"));
    let parsed_gh = keyfold_crypto::parse_otp_input(&preview.items[0].totp_secret).unwrap();
    assert_eq!(parsed_gh.secret.as_str(), "JBSWY3DPEHPK3PXP");
    assert_eq!(parsed_gh.issuer.as_deref(), Some("GitHub"));
    // Non-default SHA-256 8-digit 60s OTPAuth preserved & percent-encoded
    assert!(preview.items[1].totp_secret.contains("algorithm=SHA256"));
    assert!(preview.items[1].totp_secret.contains("digits=8"));
    assert!(preview.items[1].totp_secret.contains("period=60"));
    assert!(preview.items[1].totp_secret.contains("Example%20Bank"));
    let parsed_bank = keyfold_crypto::parse_otp_input(&preview.items[1].totp_secret).unwrap();
    assert_eq!(parsed_bank.digits, 8);
    assert_eq!(parsed_bank.period, 60);
    // The invalid OTP is retained with a warning.
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("review_input:invalid_totp:")));
}

#[test]
fn cxf_r2_mixed_passkey_ssh_multi_basic_hmac_pair_binary_ids_and_issuer_encoding() {
    let created = keyfold_crypto::create_passkey_credential("mixed.example", true).unwrap();
    let cred_b64 = base64url_encode(&created.credential_id);
    let key_b64 = base64url_encode(created.private_key_pkcs8.as_der());
    let uh_b64 = base64url_encode(b"user-handle-r2");
    let uv_b64 = base64url_encode(b"hmac-with-uv-secret-bytes-123456");
    let no_uv_b64 = base64url_encode(b"hmac-no-uv-secret-bytes-65432100");
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYDATA\n-----END OPENSSH PRIVATE KEY-----";
    let ssh_b64 = base64url_encode(ssh_pem.as_bytes());
    let non_utf8_ssh = base64url_encode(&[0xFF, 0xFE, 0x00, 0x01, 0x80]);

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.other",
          "exporterDisplayName": "Other",
          "timestamp": 1765900200,
          "accounts": [{{
            "id": "YWNjb3VudC0xMjM0NTY3OA",
            "username": "alice",
            "collections": [],
            "items": [
              {{
                "id": "aXRlbS0xMjM0NTY3ODkwMTI",
                "title": "Mixed Passkey And SSH",
                "scope": {{"urls": ["https://mixed.example"]}},
                "credentials": [
                  {{"type": "generated-password", "value": {{"fieldType": "concealed-string", "value": "gen-pw-1"}}}},
                  {{"type": "basic-auth", "username": {{"value": "primary@mixed.example"}}}},
                  {{"type": "basic-auth", "username": {{"value": "secondary@mixed.example"}}, "password": {{"value": "second-pw"}}}},
                  {{"type": "passkey", "credentialId": "{cred_b64}", "rpId": "mixed.example", "username": "pk@mixed.example", "userHandle": "{uh_b64}", "key": "{key_b64}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "{uv_b64}", "credWithoutUV": "{no_uv_b64}"}}, "largeBlob": {{"blob": "AAAA"}}}}}},
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": "{ssh_b64}", "publicKey": "ssh-ed25519 AAAA_TEST"}},
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "sha256", "digits": 8, "period": 60, "issuer": "Example & Corp"}}
                ]
              }},
              {{
                "id": "aXRlbS0yMjM0NTY3ODkwMTI",
                "title": "Binary SSH",
                "credentials": [
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": "{non_utf8_ssh}", "publicKey": "ssh-ed25519 AAAA_BIN"}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let reg = MigrationRegistry::default();
    let preview = reg.parse_for_provider("cxf", "r2.cxf", cxf.as_bytes()).unwrap();
    // An extension warning and a refused key are distinct diagnostics.
    assert!(preview.summary.warnings.iter().any(|w| w.contains("passkey_large_blob")));
    assert!(preview.summary.warnings.iter().any(|w| w.contains("ssh_private_key")));

    let mixed = preview.items.iter().find(|i| i.title == "Mixed Passkey And SSH").unwrap();
    // B2: Mixed SSH + Passkey splits the passkey into a standalone Passkey Login while keeping
    // the primary Login (with SSH key, secondary basic-auth, generated password, and TOTP) intact!
    assert_eq!(mixed.item_kind, "login");
    assert!(mixed.passkeys.is_empty());
    let mixed_pk = preview
        .items
        .iter()
        .find(|i| i.passkeys.iter().any(|p| p.rp_id == "mixed.example"))
        .expect("Isolated passkey from mixed SSH+Passkey item (`B2`)");
    assert_eq!(mixed_pk.passkeys.len(), 1);
    assert_eq!(mixed_pk.passkeys[0].hmac_secret, format!("{uv_b64}:{no_uv_b64}"));
    // Basic-auth pair 1 kept paired (primary@mixed.example + empty password; NOT mixed with second-pw or gen-pw-1!)
    assert_eq!(mixed.username, "primary@mixed.example");
    assert_eq!(mixed.password, "");
    let all_fields: Vec<&MigratedExtraField> = mixed.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(all_fields.iter().any(|f| f.value == "second-pw"));
    assert!(all_fields.iter().any(|f| f.value == "gen-pw-1"));
    assert!(all_fields.iter().any(|f| f.value == ssh_pem));
    // Percent-encoded issuer parses cleanly through keyfold_crypto::parse_otp_input
    assert!(mixed.totp_secret.contains("Example%20%26%20Corp"));
    let parsed_otp = keyfold_crypto::parse_otp_input(&mixed.totp_secret).unwrap();
    assert_eq!(parsed_otp.digits, 8);
    assert_eq!(parsed_otp.period, 60);

    // Export back to CXF: verify structured HMAC pair, canonical Base64URL binary IDs, and standard binary SSH key
    let mut srv_meta = MigratedDevMeta::default();
    srv_meta.host = "10.0.0.9".to_string();
    srv_meta.ssh_private_key = ssh_pem.to_string();
    srv_meta.ssh_public_key = "ssh-ed25519 AAAA_TEST".to_string();
    let srv_item = MigratedVaultItem {
        source_id: "srv-r2-1".to_string(),
        source_vault: "Prod Ops".to_string(),
        source_category: "Server".to_string(),
        item_kind: "server".to_string(),
        title: "Bastion".to_string(),
        domains: Vec::new(),
        username: "ops".to_string(),
        password: String::new(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: srv_meta,
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported = providers::cxf::export_items_to_cxf_json("Alice", &[mixed_pk.clone(), srv_item], 1765900300);
    assert!(exported.contains("\"hmacCredentials\""));
    assert!(exported.contains(&format!("\"credWithUV\":\"{uv_b64}\"")));
    assert!(exported.contains(&format!("\"credWithoutUV\":\"{no_uv_b64}\"")));
    assert!(exported.contains("\"keyType\":\"ed25519\""));
    assert!(exported.contains(&format!("\"privateKey\":\"{ssh_b64}\"")));
    assert!(!exported.contains("kf-vault-1"));
    assert!(!exported.contains("kf-account-1"));

    // Re-import exported CXF and verify HMAC pair + SSH PEM roundtrip losslessly
    let round = reg.parse_for_provider("cxf", "round.cxf", exported.as_bytes()).unwrap();
    assert_eq!(round.items[0].passkeys[0].hmac_secret, format!("{uv_b64}:{no_uv_b64}"));
    assert_eq!(round.items[1].item_kind, "server");
    assert_eq!(round.items[1].dev_meta.ssh_private_key, ssh_pem);
    assert_eq!(round.items[1].source_vault, "Prod Ops");
}

#[test]
fn cxf_r3_passkey_rp_isolation_multi_api_ssh_totp_validation_and_server_pubkey() {
    let pk_a = keyfold_crypto::create_passkey_credential("a.example", true).unwrap();
    let pk_b = keyfold_crypto::create_passkey_credential("b.example", true).unwrap();
    let pk_a_id = base64url_encode(&pk_a.credential_id);
    let pk_a_key = base64url_encode(pk_a.private_key_pkcs8.as_der());
    let pk_b_id = base64url_encode(&pk_b.credential_id);
    let pk_b_key = base64url_encode(pk_b.private_key_pkcs8.as_der());
    let uh = base64url_encode(b"user-r3");
    let ssh1 = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEY_ONE\n-----END OPENSSH PRIVATE KEY-----";
    let ssh2 = "-----BEGIN OPENSSH PRIVATE KEY-----\nKEY_TWO\n-----END OPENSSH PRIVATE KEY-----";
    let ssh1_b64 = base64url_encode(ssh1.as_bytes());
    let ssh2_b64 = base64url_encode(ssh2.as_bytes());

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.other",
          "exporterDisplayName": "Other",
          "timestamp": 1765900500,
          "accounts": [{{
            "id": "YWNjb3VudC0xMjM0NTY3OA",
            "collections": [],
            "items": [
              {{
                "id": "aXRlbS1pc29sYXRlLTAx",
                "title": "Hybrid Two RPs",
                "scope": {{"urls": ["https://login.a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "alice@a.example"}}, "password": {{"value": "PwA!123"}}}},
                  {{"type": "passkey", "credentialId": "{pk_a_id}", "rpId": "a.example", "username": "alice@a.example", "userHandle": "{uh}", "key": "{pk_a_key}"}},
                  {{"type": "passkey", "credentialId": "{pk_b_id}", "rpId": "b.example", "username": "alice@b.example", "userHandle": "{uh}", "key": "{pk_b_key}"}}
                ]
              }},
              {{
                "id": "aXRlbS1tdWx0aS1hcGk",
                "title": "Multi API And GenPw",
                "credentials": [
                  {{"type": "api-key", "username": {{"value": "acct1"}}, "key": {{"value": "sk-first"}}, "keyType": {{"value": "Stripe"}}}},
                  {{"type": "api-key", "username": {{"value": "acct2"}}, "key": {{"value": "sk-second"}}, "keyType": {{"value": "Twilio"}}}},
                  {{"type": "generated-password", "value": {{"fieldType": "concealed-string", "value": "gen-api-extra"}}}}
                ]
              }},
              {{
                "id": "aXRlbS1tdWx0aS1zc2g",
                "title": "Multi SSH",
                "scope": {{"urls": ["ssh://prod.internal"]}},
                "credentials": [
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": "{ssh1_b64}", "publicKey": "ssh-ed25519 PUB1"}},
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": "{ssh2_b64}", "publicKey": "ssh-ed25519 PUB2"}}
                ]
              }},
              {{
                "id": "aXRlbS13aWZpLW5vdGU",
                "title": "Office Wi-Fi",
                "credentials": [
                  {{"type": "wifi", "ssid": {{"value": "Corp5G"}}, "password": {{"value": "WifiSecret!"}}}}
                ]
              }},
              {{
                "id": "aXRlbS1nZW4tb25seQ",
                "title": "Standalone GenPw",
                "credentials": [
                  {{"type": "generated-password", "value": {{"fieldType": "concealed-string", "value": "only-gen-secret"}}}}
                ]
              }},
              {{
                "id": "aXRlbS10b3RwLXVzZXI",
                "title": "TOTP With User And Bad Short",
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "username": "totp-user@corp.io", "issuer": "CorpIdP"}},
                  {{"type": "totp", "secret": "JBSWY3DP"}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let reg = MigrationRegistry::default();
    let preview = reg.parse_for_provider("cxf", "r3.cxf", cxf.as_bytes()).unwrap();
    // 6 source items + 1 isolated b.example passkey item = 7 items; short TOTP dropped = 1
    assert_eq!(preview.summary.total_items, 7);
    assert!(preview.summary.warnings.iter().any(|w| w.ends_with(":invalid_totp")));

    // F085: Password item only has a.example passkey & login.a.example/a.example domains (NEVER b.example!)
    let item_a = preview.items.iter().find(|i| i.password == "PwA!123").unwrap();
    assert_eq!(item_a.passkeys.len(), 1);
    assert_eq!(item_a.passkeys[0].rp_id, "a.example");
    assert!(!item_a.domains.iter().any(|d| d == "b.example"));
    let item_b = preview.items.iter().find(|i| i.passkeys.iter().any(|p| p.rp_id == "b.example")).unwrap();
    assert!(item_b.password.is_empty());
    assert_eq!(item_b.domains, vec!["b.example".to_string()]);
    assert_eq!(item_b.username, "alice@b.example");

    // F091 + F104: Multi API keys + mixed generated-password all preserved
    let api_item = preview.items.iter().find(|i| i.title == "Multi API And GenPw").unwrap();
    assert_eq!(api_item.item_kind, "apiCredential");
    assert_eq!(api_item.password, "sk-first");
    let api_fields: Vec<&MigratedExtraField> = api_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(api_fields.iter().any(|f| f.value == "sk-second"));
    assert!(api_fields.iter().any(|f| f.value == "acct2"));
    assert!(api_fields.iter().any(|f| f.value == "gen-api-extra"));

    // F091: Multi SSH keys preserved
    let ssh_item = preview.items.iter().find(|i| i.title == "Multi SSH").unwrap();
    assert_eq!(ssh_item.item_kind, "server");
    assert_eq!(ssh_item.dev_meta.ssh_private_key, ssh1);
    assert_eq!(ssh_item.dev_meta.ssh_public_key, "ssh-ed25519 PUB1");
    let ssh_fields: Vec<&MigratedExtraField> = ssh_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(ssh_fields.iter().any(|f| f.value == ssh2));
    assert!(ssh_fields.iter().any(|f| f.value == "ssh-ed25519 PUB2"));

    // F103 + F274: Custom-field-only secureNote preserves Wi-Fi `password` secret & gets non-empty body
    let wifi_item = preview.items.iter().find(|i| i.title == "Office Wi-Fi").unwrap();
    assert_eq!(wifi_item.item_kind, "secureNote");
    assert_eq!(wifi_item.notes, "Office Wi-Fi");
    let wifi_fields: Vec<&MigratedExtraField> =
        wifi_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        wifi_fields.iter().any(|f| f.field_type == "password" && f.value == "WifiSecret!"),
        "Wi-Fi `password` secret MUST be preserved (`F274`): {:?}",
        wifi_fields
    );

    // F104: Standalone generated-password preserved
    let gen_item = preview.items.iter().find(|i| i.title == "Standalone GenPw").unwrap();
    assert_eq!(gen_item.item_kind, "login");
    assert_eq!(gen_item.password, "only-gen-secret");

    // F105 + F106: TOTP username & issuer preserved, invalid short TOTP rejected
    let totp_item = preview.items.iter().find(|i| i.title == "TOTP With User And Bad Short").unwrap();
    assert_eq!(totp_item.username, "totp-user@corp.io");
    assert!(totp_item.totp_secret.contains("issuer=CorpIdP"));
    let parsed = keyfold_crypto::parse_otp_input(&totp_item.totp_secret).unwrap();
    assert_eq!(parsed.issuer.as_deref(), Some("CorpIdP"));

    // F107: Server with sshPublicKey only (empty sshPrivateKey) roundtrips cleanly through CXF
    let mut pub_only_meta = MigratedDevMeta::default();
    pub_only_meta.host = "bastion.internal".to_string();
    pub_only_meta.ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA_ONLY_PUB".to_string();
    let pub_srv = MigratedVaultItem {
        source_id: "srv-pub-only".to_string(),
        source_vault: "Infra".to_string(),
        source_category: "Server".to_string(),
        item_kind: "server".to_string(),
        title: "PubOnly Bastion".to_string(),
        domains: Vec::new(),
        username: "ops".to_string(),
        password: String::new(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: pub_only_meta,
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let pub_cxf = providers::cxf::export_items_to_cxf_json("Keyfold", &[pub_srv], 1765900600);
    let pub_re = reg.parse_for_provider("cxf", "pub.cxf", pub_cxf.as_bytes()).unwrap();
    assert_eq!(pub_re.items.len(), 1);
    assert_eq!(pub_re.items[0].item_kind, "server");
    assert_eq!(
        pub_re.items[0].dev_meta.ssh_public_key,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA_ONLY_PUB"
    );
}

#[test]
fn cxf_r4_totp_isolation_multi_user_passkey_hybrid_ssh_api_meta_fields_and_user_handle_len() {
    let pk1 = keyfold_crypto::create_passkey_credential("app.example", true).unwrap();
    let pk2 = keyfold_crypto::create_passkey_credential("app.example", true).unwrap();
    let pk_other = keyfold_crypto::create_passkey_credential("other.example", true).unwrap();
    let uh_ok = base64url_encode(b"u-valid");
    let uh_too_long = base64url_encode(&[0x41u8; 65]);
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nR4_SSH\n-----END OPENSSH PRIVATE KEY-----";
    let ssh_b64 = base64url_encode(ssh_pem.as_bytes());

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.other",
          "exporterDisplayName": "Other",
          "timestamp": 1765900800,
          "accounts": [{{
            "id": "YWNjb3VudC0xMjM0NTY3OA",
            "collections": [],
            "items": [
              {{
                "id": "aXRlbS1tdWx0aS11c2Vy",
                "title": "Shared RP Passkeys",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{}", "rpId": "app.example", "username": "alice@app.example", "userHandle": "{uh_ok}", "key": "{}"}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "app.example", "username": "bob@app.example", "userHandle": "{uh_ok}", "key": "{}"}},
                  {{"type": "passkey", "credentialId": "YmFk", "rpId": "app.example", "username": "long", "userHandle": "{uh_too_long}", "key": "{}"}}
                ]
              }},
              {{
                "id": "aXRlbS10b3RwLXNjb3Bl",
                "title": "Scoped TOTP + Other RP Passkey",
                "scope": {{"urls": ["https://totp-only.example"]}},
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "Corp", "username": "alice"}},
                  {{"type": "totp", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "issuer": "Corp", "username": "bob"}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "other.example", "username": "other@example", "userHandle": "{uh_ok}", "key": "{}"}}
                ]
              }},
              {{
                "id": "aXRlbS1zc2gtYXBp",
                "title": "Hybrid Server With API + Extra Meta",
                "scope": {{"urls": ["ssh://srv.internal"]}},
                "credentials": [
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": "{ssh_b64}"}},
                  {{"type": "api-key", "key": {{"value": "sk-hybrid-srv"}}, "keyType": {{"value": "Cloud"}}}},
                  {{"type": "custom-fields", "label": "Keyfold Server", "fields": [
                    {{"label": "host", "fieldType": "string", "value": "srv.internal"}},
                    {{"label": "Recovery Code", "fieldType": "concealed-string", "value": "RCV-999"}}
                  ]}}
                ]
              }}
            ]
          }}]
        }}"#,
        base64url_encode(&pk1.credential_id),
        base64url_encode(pk1.private_key_pkcs8.as_der()),
        base64url_encode(&pk2.credential_id),
        base64url_encode(pk2.private_key_pkcs8.as_der()),
        base64url_encode(pk2.private_key_pkcs8.as_der()),
        base64url_encode(&pk_other.credential_id),
        base64url_encode(pk_other.private_key_pkcs8.as_der()),
    );

    let reg = MigrationRegistry::default();
    let preview = reg.parse_for_provider("cxf", "r4.cxf", cxf.as_bytes()).unwrap();
    // F138: the oversized user handle rejects the credential.
    assert!(preview.summary.warnings.iter().any(|w| w.starts_with("invalid_passkey_skipped:")));

    // F120: Multi-user passkey bundle split into 2 isolated items (alice + bob)
    let alice_pk = preview.items.iter().find(|i| i.username == "alice@app.example").unwrap();
    let bob_pk = preview.items.iter().find(|i| i.username == "bob@app.example").unwrap();
    assert_eq!(alice_pk.passkeys.len(), 1);
    assert_eq!(bob_pk.passkeys.len(), 1);

    // F122: Scoped TOTP Login does NOT include unrelated other.example domain
    let totp_scoped = preview.items.iter().find(|i| i.title == "Scoped TOTP + Other RP Passkey").unwrap();
    assert_eq!(totp_scoped.domains, vec!["totp-only.example".to_string()]);
    assert!(totp_scoped.passkeys.is_empty());
    let iso_other = preview.items.iter().find(|i| i.passkeys.iter().any(|p| p.rp_id == "other.example")).unwrap();
    assert_eq!(iso_other.domains, vec!["other.example".to_string()]);

    // F133: Multi-TOTP with same issuer & different accounts roundtrips per-OTP username!
    let totp_exported = providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(totp_scoped), 1765900810);
    assert!(totp_exported.contains("\"username\":\"alice\""));
    assert!(totp_exported.contains("\"username\":\"bob\""));
    let totp_re = reg.parse_for_provider("cxf", "totp.cxf", totp_exported.as_bytes()).unwrap();
    let otp_vals: Vec<String> = totp_re.items[0].sections.iter().flat_map(|s| &s.fields).filter(|f| f.field_type == "otp").map(|f| f.value.clone()).collect();
    assert_eq!(otp_vals.len(), 2);
    assert!(otp_vals.iter().any(|v| v.contains("Corp:alice")));
    assert!(otp_vals.iter().any(|v| v.contains("Corp:bob")));

    // F127 + F128: Hybrid SSH + API + extra field inside "Keyfold Server" all preserved!
    let hybrid_srv = preview.items.iter().find(|i| i.title == "Hybrid Server With API + Extra Meta").unwrap();
    assert_eq!(hybrid_srv.item_kind, "server");
    let srv_fields: Vec<&MigratedExtraField> = hybrid_srv.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(srv_fields.iter().any(|f| f.value == "sk-hybrid-srv"));
    assert!(srv_fields.iter().any(|f| f.value == "RCV-999"));

    // F129 + F134: Host+SSH-key-only Server (empty username/password/notes) AND API envPrefix/scope roundtrip!
    let mut bare_srv_meta = MigratedDevMeta::default();
    bare_srv_meta.host = "bare.internal".to_string();
    bare_srv_meta.ssh_private_key = ssh_pem.to_string();
    let mut api_meta = MigratedDevMeta::default();
    api_meta.provider = "Stripe".to_string();
    api_meta.env_prefix = "STRIPE".to_string();
    api_meta.scope = "read:charges".to_string();
    let extra_items = vec![
        MigratedVaultItem {
            source_id: "bare-srv".to_string(),
            source_vault: "Infra".to_string(),
            source_category: "Server".to_string(),
            item_kind: "server".to_string(),
            title: "Bare SSH Box".to_string(),
            domains: Vec::new(),
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: bare_srv_meta,
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "cli-api".to_string(),
            source_vault: "Infra".to_string(),
            source_category: "API Key".to_string(),
            item_kind: "apiCredential".to_string(),
            title: "Stripe CLI".to_string(),
            domains: Vec::new(),
            username: "acct".to_string(),
            password: "sk_live_cli".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: api_meta,
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
    ];
    let rt_json = providers::cxf::export_items_to_cxf_json("Keyfold", &extra_items, 1765900820);
    let rt = reg.parse_for_provider("cxf", "rt.cxf", rt_json.as_bytes()).unwrap();
    assert_eq!(rt.items.len(), 2);
    assert_eq!(rt.items[0].item_kind, "server");
    assert_eq!(rt.items[0].dev_meta.host, "bare.internal");
    assert_eq!(rt.items[0].dev_meta.ssh_private_key, ssh_pem);
    assert_eq!(rt.items[1].item_kind, "apiCredential");
    assert_eq!(rt.items[1].dev_meta.env_prefix, "STRIPE");
    assert_eq!(rt.items[1].dev_meta.scope, "read:charges");
}

#[test]
fn cxf_r5_scope_rejection_single_url_multi_user_notes_ssh_login_note_password_dedup_and_subcollections() {
    let pk1 = keyfold_crypto::create_passkey_credential("other.example", true).unwrap();
    let pk2 = keyfold_crypto::create_passkey_credential("shared.example", true).unwrap();
    let pk3 = keyfold_crypto::create_passkey_credential("shared.example", true).unwrap();
    let pk4 = keyfold_crypto::create_passkey_credential("dup.example", true).unwrap();
    let pk4_alt = keyfold_crypto::create_passkey_credential("dup.example", true).unwrap();
    let cred1 = base64url_encode(&pk1.credential_id);
    let key1 = base64url_encode(pk1.private_key_pkcs8.as_der());
    let cred2 = base64url_encode(&pk2.credential_id);
    let key2 = base64url_encode(pk2.private_key_pkcs8.as_der());
    let cred3 = base64url_encode(&pk3.credential_id);
    let key3 = base64url_encode(pk3.private_key_pkcs8.as_der());
    let cred4 = base64url_encode(&pk4.credential_id);
    let key4 = base64url_encode(pk4.private_key_pkcs8.as_der());
    let key4_alt = base64url_encode(pk4_alt.private_key_pkcs8.as_der());
    let uh_alice = base64url_encode(b"alice-r5");
    let uh_bob = base64url_encode(b"bob-r5");
    let hmac_b64 = base64url_encode(&[0xAB; 32]);
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nR5TESTKEY\n-----END OPENSSH PRIVATE KEY-----";
    let ssh_b64 = base64url_encode(ssh_pem.as_bytes());

    let cxf_doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterName": "R5Suite",
          "timestamp": 1765900900,
          "accounts": [{{
            "id": "acc-r5",
            "userName": "DefaultVault",
            "collections": [{{
              "id": "col-root",
              "title": "",
              "subcollections": [{{
                "id": "col-sub",
                "title": "NestedOps",
                "items": [{{"item": "it-subcol"}}]
              }}]
            }}],
            "items": [
              {{
                "id": "it-punycode",
                "title": "Punycode Scoped Password + Other Passkey",
                "scope": {{"urls": ["https://xn--bcher-kva.de"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "u@puny"}}, "password": {{"value": "pw-puny"}}}},
                  {{"type": "passkey", "credentialId": "{cred1}", "rpId": "other.example", "userName": "u@other", "userHandle": "{uh_alice}", "key": "{key1}"}}
                ]
              }},
              {{
                "id": "it-semicolon",
                "title": "Semicolon Path URL",
                "scope": {{"urls": ["https://safe.example/path;evil.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "semi@safe"}}, "password": {{"value": "pw-semi"}}}}
                ]
              }},
              {{
                "id": "it-multiuser-notes",
                "title": "Team Passkeys With Note",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cred2}", "rpId": "shared.example", "userName": "alice@team", "userHandle": "{uh_alice}", "key": "{key2}"}},
                  {{"type": "passkey", "credentialId": "{cred3}", "rpId": "shared.example", "userName": "bob@team", "userHandle": "{uh_bob}", "key": "{key3}"}},
                  {{"type": "note", "content": {{"value": "Keep this team note"}}}}
                ]
              }},
              {{
                "id": "it-ssh-basic-nohost",
                "title": "Hostless SSH + Basic",
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "ops"}}, "password": {{"value": "pw-ops"}}}},
                  {{"type": "ssh-key", "privateKey": "{ssh_b64}", "publicKey": "ssh-ed25519 AAAATEST"}}
                ]
              }},
              {{
                "id": "it-dup-hmac",
                "title": "Dup Passkey Merges HMAC + Flags Conflict",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cred4}", "rpId": "dup.example", "userName": "dup@ex", "userHandle": "{uh_alice}", "key": "{key4}"}},
                  {{"type": "passkey", "credentialId": "{cred4}", "rpId": "dup.example", "userName": "dup@ex", "userHandle": "{uh_alice}", "key": "{key4}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "{hmac_b64}"}}}}}},
                  {{"type": "passkey", "credentialId": "{cred4}", "rpId": "dup.example", "userName": "dup@ex", "userHandle": "{uh_alice}", "key": "{key4_alt}"}}
                ]
              }},
              {{
                "id": "it-subcol",
                "title": "Subcollection Item",
                "credentials": [
                  {{"type": "note", "content": {{"value": "Inside nested subcollection"}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let reg = MigrationRegistry::default();
    let preview = reg.parse_for_provider("cxf", "r5.cxf", cxf_doc.as_bytes()).unwrap();

    // F146: Punycode URL rejected -> password item MUST NOT bind to `other.example`!
    let puny_pw = preview.items.iter().find(|i| i.password == "pw-puny").unwrap();
    assert!(puny_pw.domains.is_empty());
    assert!(puny_pw.passkeys.is_empty());
    assert!(preview.items.iter().any(|i| i.passkeys.iter().any(|p| p.rp_id == "other.example")));

    // F147: Semicolon inside URL path MUST NOT become an extra autofill domain!
    let semi = preview.items.iter().find(|i| i.title == "Semicolon Path URL").unwrap();
    assert_eq!(semi.domains, vec!["safe.example".to_string()]);

    // F151: Multi-user passkey item WITH note splits Bob out while preserving note on Alice!
    let alice_note = preview.items.iter().find(|i| i.username == "alice@team").unwrap();
    assert_eq!(alice_note.notes, "Keep this team note");
    assert_eq!(alice_note.passkeys.len(), 1);
    let bob_iso = preview.items.iter().find(|i| i.username == "bob@team").unwrap();
    assert_eq!(bob_iso.passkeys.len(), 1);
    assert_eq!(bob_iso.passkeys[0].rp_id, "shared.example");

    // F152: Hostless SSH + basic-auth preserves SSH private/public keys into custom fields!
    let hostless = preview.items.iter().find(|i| i.title == "Hostless SSH + Basic").unwrap();
    let hostless_fields: Vec<&MigratedExtraField> = hostless.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(hostless_fields.iter().any(|f| f.value == ssh_pem));
    assert!(hostless_fields.iter().any(|f| f.value == "ssh-ed25519 AAAATEST"));

    // F156: Duplicate passkey merges missing HMAC secret AND warns on conflicting private key!
    let dup_item = preview.items.iter().find(|i| i.title == "Dup Passkey Merges HMAC + Flags Conflict").unwrap();
    // The copy under the same key completes the first one. The one under another key is not
    // chosen between here: the item carries both, and the merge refuses such an item whole.
    assert_eq!(dup_item.passkeys.len(), 2);
    assert_eq!(dup_item.passkeys[0].hmac_secret, hmac_b64);
    assert_eq!(dup_item.passkeys[0].credential_id, dup_item.passkeys[1].credential_id);
    assert_ne!(dup_item.passkeys[0].private_key_pkcs8, dup_item.passkeys[1].private_key_pkcs8);
    assert!(preview.summary.warnings.iter().any(|w| w.contains("duplicate_passkey_key_conflict")));

    // F160: Nested subcollection under untitled parent maps item to "NestedOps"!
    let sub_item = preview.items.iter().find(|i| i.title == "Subcollection Item").unwrap();
    assert_eq!(sub_item.source_vault, "NestedOps");

    // F153: URL-less 1Password Password item (secureNote with top-level password) survives CXF export/import!
    let note_pw_item = MigratedVaultItem {
        source_id: "op-005-nourl".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Password".to_string(),
        item_kind: "secureNote".to_string(),
        title: "Safe Combination".to_string(),
        domains: Vec::new(),
        username: String::new(),
        password: "Safe-Combo-9988!".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported_note = providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&note_pw_item), 1765900905);
    let reparsed_note = reg.parse_for_provider("cxf", "note.cxf", exported_note.as_bytes()).unwrap();
    assert_eq!(reparsed_note.items.len(), 1);
    assert_eq!(reparsed_note.items[0].item_kind, "secureNote");
    assert_eq!(reparsed_note.items[0].password, "Safe-Combo-9988!");
}

#[test]
fn cxf_r6_csv_single_url_mixed_multi_user_passkey_wifi_passphrase_and_note_with_totp() {
    let reg = MigrationRegistry::default();

    // F166: Apple Passwords CSV single URL with semicolon in path MUST NOT split into 2 domains!
    let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
                     SemicolonSite,https://safe.example/path;evil.example,alice,pw123,,\n";
    let csv_prev = reg.parse_for_provider("apple_passwords", "Passwords.csv", apple_csv.as_bytes()).unwrap();
    assert_eq!(csv_prev.items.len(), 1);
    assert_eq!(csv_prev.items[0].domains, vec!["safe.example".to_string()]);

    // F171 + F174: Mixed basic-auth (Alice) + Alice & Bob passkeys splits Bob out; Wi-Fi `passphrase` preserved!
    let pk_a = keyfold_crypto::create_passkey_credential("corp.example", true).unwrap();
    let pk_b = keyfold_crypto::create_passkey_credential("corp.example", true).unwrap();
    let cxf_doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterName": "R6Suite",
          "timestamp": 1765901000,
          "accounts": [{{
            "id": "acc-r6",
            "collections": [],
            "items": [
              {{
                "id": "it-mixed-multi",
                "title": "Corp Mixed Multi-User",
                "scope": {{"urls": ["https://corp.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "alice@corp.example"}}, "password": {{"value": "alice-pw"}}}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "corp.example", "userName": "alice@corp.example", "userHandle": "YWxpY2U", "key": "{}"}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "corp.example", "userName": "bob@corp.example", "userHandle": "Ym9i", "key": "{}"}}
                ]
              }},
              {{
                "id": "it-wifi-passphrase",
                "title": "Lab Wi-Fi",
                "credentials": [
                  {{"type": "wifi", "ssid": {{"value": "LabNet"}}, "passphrase": {{"value": "WiFi-Passphrase-99"}}}}
                ]
              }}
            ]
          }}]
        }}"#,
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
        base64url_encode(&pk_b.credential_id),
        base64url_encode(pk_b.private_key_pkcs8.as_der()),
    );
    let prev = reg.parse_for_provider("cxf", "r6.cxf", cxf_doc.as_bytes()).unwrap();
    let alice_mixed = prev.items.iter().find(|i| i.username == "alice@corp.example").unwrap();
    assert_eq!(alice_mixed.password, "alice-pw");
    assert_eq!(alice_mixed.passkeys.len(), 1);
    assert_eq!(alice_mixed.passkeys[0].user_name, "alice@corp.example");
    let bob_split = prev.items.iter().find(|i| i.username == "bob@corp.example").unwrap();
    assert_eq!(bob_split.password, "");
    assert_eq!(bob_split.passkeys.len(), 1);
    assert_eq!(bob_split.passkeys[0].rp_id, "corp.example");

    let wifi = prev.items.iter().find(|i| i.title == "Lab Wi-Fi").unwrap();
    let wifi_fields: Vec<&MigratedExtraField> = wifi.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(wifi_fields.iter().any(|f| f.value == "LabNet"));
    assert!(wifi_fields.iter().any(|f| f.value == "WiFi-Passphrase-99"));

    // F173: URL-less Secure Note with BOTH top-level password AND TOTP stays `secureNote` and preserves both!
    let note_pw_totp = MigratedVaultItem {
        source_id: "op-005-totp".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Password".to_string(),
        item_kind: "secureNote".to_string(),
        title: "Hardware Safe".to_string(),
        domains: Vec::new(),
        username: String::new(),
        password: "Safe-Master-PIN!".to_string(),
        totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported = providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(&note_pw_totp), 1765901005);
    let reparsed = reg.parse_for_provider("cxf", "note-totp.cxf", exported.as_bytes()).unwrap();
    assert_eq!(reparsed.items.len(), 1);
    assert_eq!(reparsed.items[0].item_kind, "secureNote");
    assert_eq!(reparsed.items[0].password, "Safe-Master-PIN!");
    assert!(!reparsed.items[0].totp_secret.is_empty());
}

#[test]
fn cxf_r7_domainless_hybrid_attached_user_order_independent_nested_hmac_totp_api_ssh_and_note_totp() {
    let reg = MigrationRegistry::default();
    let pk_a = keyfold_crypto::create_passkey_credential("a.example", true).unwrap();
    let pk_b = keyfold_crypto::create_passkey_credential("b.example", true).unwrap();
    let pk_c = keyfold_crypto::create_passkey_credential("a.example", true).unwrap();

    // F194 (attached-only username fallback), F195 (order-independent multi-account split),
    // F203 (nested unknown credential warns), F204 (invalid HMAC base64 warns), F205 (issuer == username kept)
    let cxf_doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765902000,
          "accounts": [{{
            "id": "acc-r7",
            "collections": [],
            "items": [
              {{
                "id": "it-f194",
                "title": "F194 Attached User",
                "scope": {{"urls": ["https://a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "password": {{"value": "pw-f194"}}}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "b.example", "userName": "bob-wrong", "userHandle": "Ym9i", "key": "{}"}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "a.example", "userName": "alice-right", "userHandle": "YWxpY2U", "key": "{}"}}
                ]
              }},
              {{
                "id": "it-f195",
                "title": "F195 Order Independent",
                "scope": {{"urls": ["https://a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "alice"}}, "password": {{"value": "alice-pw"}}}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "a.example", "userName": "bob", "userHandle": "Ym9i", "key": "{}"}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "a.example", "userName": "carol", "userHandle": "Y2Fyb2w", "key": "{}"}}
                ]
              }},
              {{
                "id": "it-f203-f204-f205",
                "title": "F203 Nested And Bad HMAC",
                "scope": {{"urls": ["https://a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "u"}}, "password": {{"value": "p"}}}},
                  {{"type": "item-reference", "reference": {{"item": "other-id", "account": "acc-r7"}}}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "a.example", "userName": "u", "userHandle": "dQ", "key": "{}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "!!!NOT_BASE64!!!"}}}}}},
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "GitHub", "username": "github"}}
                ]
              }}
            ]
          }}]
        }}"#,
        base64url_encode(&pk_b.credential_id),
        base64url_encode(pk_b.private_key_pkcs8.as_der()),
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
        base64url_encode(&pk_c.credential_id),
        base64url_encode(pk_c.private_key_pkcs8.as_der()),
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
    );
    let prev = reg.parse_for_provider("cxf", "r7.cxf", cxf_doc.as_bytes()).unwrap();

    // F194: Primary a.example item MUST use `alice-right`, NEVER isolated `bob-wrong`!
    let f194 = prev.items.iter().find(|i| i.title == "F194 Attached User").unwrap();
    assert_eq!(f194.username, "alice-right");

    // F195: Alice keeps password with 0 passkeys; BOTH Bob & Carol are isolated cleanly!
    let f195_alice = prev.items.iter().find(|i| i.title == "F195 Order Independent").unwrap();
    assert_eq!(f195_alice.username, "alice");
    assert!(f195_alice.passkeys.is_empty());
    assert!(prev.items.iter().any(|i| i.username == "bob" && i.passkeys.len() == 1));
    assert!(prev.items.iter().any(|i| i.username == "carol" && i.passkeys.len() == 1));

    // F203 + F204 + B3: Unknown credential type `item-reference` is skipped cleanly with warning & damaged flag;
    assert_eq!(prev.summary.warnings[0], "credential_not_imported");
    assert!(prev.summary.warnings.iter().any(|w| w.ends_with(":item-reference")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("invalid_hmac_secret")));

    // F205: Explicit issuer="GitHub", username="github" MUST roundtrip BOTH!
    let f205_item = prev.items.iter().find(|i| i.title == "F203 Nested And Bad HMAC").unwrap();
    assert!(f205_item.totp_secret.contains("GitHub:github"));
    let re_exp = providers::cxf::export_items_to_cxf_json("Keyfold", std::slice::from_ref(f205_item), 1765902001);
    assert!(re_exp.contains(r#""issuer":"GitHub""#) && re_exp.contains(r#""username":"github""#));

    // F192 (domainless hybrid Login roundtrip keeps domains == []),
    // F198 (passwordless SecureNote + TOTP roundtrip stays secureNote),
    // F202 (custom url/tel & API endpoint emit fieldType "string"),
    // F210 (provider/endpoint-only API Credential survives roundtrip),
    // F211 (unrecognized SSH key emits "ssh", NEVER false "ed25519")!
    let mut api_meta_f210 = MigratedDevMeta::default();
    api_meta_f210.provider = "Stripe".to_string();
    api_meta_f210.endpoint = "https://api.stripe.com".to_string();
    let mut ssh_meta_f211 = MigratedDevMeta::default();
    ssh_meta_f211.host = "10.0.0.9".to_string();
    ssh_meta_f211.ssh_private_key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----".to_string();
    let roundtrip_items = vec![
        MigratedVaultItem {
            source_id: "r7-f192".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title: "Domainless Hybrid".to_string(),
            domains: Vec::new(),
            username: "u".to_string(),
            password: "DomainlessPw!1".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![MigratedFieldSection {
                name: String::new(),
                fields: vec![
                    MigratedExtraField { field_type: "url".to_string(), label: "Site".to_string(), value: "https://x.test".to_string(), region: String::new(), postal: String::new(), ..Default::default() },
                    MigratedExtraField { field_type: "tel".to_string(), label: "Phone".to_string(), value: "555-0100".to_string(), region: String::new(), postal: String::new(), ..Default::default() },
                ],
            }],
            passkeys: vec![MigratedPasskey {
                credential_id: base64url_encode(&pk_b.credential_id),
                rp_id: "b.example".to_string(),
                rp_name: String::new(),
                user_handle: "dQ".to_string(),
                user_name: "u".to_string(),
                user_display_name: "U".to_string(),
                private_key_pkcs8: base64url_encode(pk_b.private_key_pkcs8.as_der()),
                cose_algorithm: -7,
                created_at_ms: 0,
                last_used_at_ms: 0,
                origin: "https://b.example".to_string(),
                hmac_secret: String::new(),
            }],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "r7-f198".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Secure Note".to_string(),
            item_kind: "secureNote".to_string(),
            title: "Note With OTP Only".to_string(),
            domains: Vec::new(),
            username: String::new(),
            password: String::new(),
            totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
            notes: "Backup codes".to_string(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "r7-f210".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "API Key".to_string(),
            item_kind: "apiCredential".to_string(),
            title: "Endpoint Only API".to_string(),
            domains: Vec::new(),
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: api_meta_f210,
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "r7-f211".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Server".to_string(),
            item_kind: "server".to_string(),
            title: "Generic PKCS8 SSH".to_string(),
            domains: Vec::new(),
            username: "root".to_string(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: ssh_meta_f211,
            sections: Vec::new(),
            passkeys: Vec::new(),
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
    ];
    let exp_json = providers::cxf::export_items_to_cxf_json("Keyfold", &roundtrip_items, 1765902002);
    // F202: Never emit non-standard `"fieldType":"url"` or `"fieldType":"phone"`!
    assert!(!exp_json.contains(r#""fieldType":"url""#));
    assert!(!exp_json.contains(r#""fieldType":"phone""#));
    // F211: Unrecognized PKCS#8 SSH key emits `"keyType":"ssh"`, NOT `"ed25519"`!
    assert!(exp_json.contains(r#""keyType":"ssh""#));

    let back = reg.parse_for_provider("cxf", "r7-rt.cxf", exp_json.as_bytes()).unwrap();
    let f192_back = back.items.iter().find(|i| i.title == "Domainless Hybrid").unwrap();
    assert!(f192_back.domains.is_empty(), "Domainless hybrid Login MUST NOT inherit passkey RP into domains (`F192`)");
    assert_eq!(f192_back.passkeys.len(), 1);

    let f198_back = back.items.iter().find(|i| i.title == "Note With OTP Only").unwrap();
    assert_eq!(f198_back.item_kind, "secureNote");
    assert!(!f198_back.totp_secret.is_empty());

    let f210_back = back.items.iter().find(|i| i.title == "Endpoint Only API").unwrap();
    assert_eq!(f210_back.item_kind, "apiCredential");
    assert_eq!(f210_back.dev_meta.provider, "Stripe");
    assert_eq!(f210_back.dev_meta.endpoint, "https://api.stripe.com");

    // Round 8 core regressions:
    // F215 (Secure Note WITH domain + password + TOTP stays secureNote),
    // F228 (Normal Login with custom section "Keyfold Secure Note" preserves Password),
    // F220 (duplicate passkey differing userHandle warns),
    // F224 (hostless API + SSH preserves first SSH key),
    // F225 (mixed Login + API preserves URL/expiry/username),
    // F226 (expiryDate-only API credential survives),
    // F227 (scope.androidApps warns unsupported),
    // F229 (TOTP issuer containing colon `ACME:SSO` preserves exact issuer & account)!
    let note_dom_pw_totp = MigratedVaultItem {
        source_id: "r8-f215".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Secure Note".to_string(),
        item_kind: "secureNote".to_string(),
        title: "Bank Note With URL".to_string(),
        domains: vec!["bank.example".to_string()],
        username: String::new(),
        password: "Note-Domain-Secret!8".to_string(),
        totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
        notes: "Vault info".to_string(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let login_with_reserved_sec = MigratedVaultItem {
        source_id: "r8-f228".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Login With Reserved Group".to_string(),
        domains: vec!["login.example".to_string()],
        username: "alice".to_string(),
        password: "MainLoginPw!1".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![MigratedFieldSection {
            name: "Keyfold Secure Note".to_string(),
            fields: vec![MigratedExtraField {
                field_type: "password".to_string(),
                label: "Password".to_string(),
                value: "SecondSecretInCustomGroup!".to_string(),
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            }],
        }],
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exp_r8_rt = providers::cxf::export_items_to_cxf_json(
        "Keyfold",
        &[note_dom_pw_totp, login_with_reserved_sec],
        1765903000,
    );
    let back_r8_rt = reg.parse_for_provider("cxf", "r8-rt.cxf", exp_r8_rt.as_bytes()).unwrap();
    let f215_back = back_r8_rt.items.iter().find(|i| i.title == "Bank Note With URL").unwrap();
    assert_eq!(f215_back.item_kind, "secureNote");
    assert_eq!(f215_back.password, "Note-Domain-Secret!8");
    assert!(!f215_back.totp_secret.is_empty());

    let f228_back = back_r8_rt.items.iter().find(|i| i.title == "Login With Reserved Group").unwrap();
    assert_eq!(f228_back.item_kind, "login");
    assert_eq!(f228_back.password, "MainLoginPw!1");
    assert!(f228_back.sections.iter().any(|s| {
        s.name == "Keyfold Secure Note"
            && s.fields.iter().any(|f| f.value == "SecondSecretInCustomGroup!")
    }));

    let r8_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765903001,
          "accounts": [{{
            "id": "acc-r8",
            "collections": [],
            "items": [
              {{
                "id": "it-f220-f225-f229",
                "title": "R8 Mixed",
                "scope": {{"urls": ["https://a.example"], "androidApps": [{{"id": "com.example.app"}}]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "alice"}}, "password": {{"value": "pw"}}}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "a.example", "userName": "alice", "userHandle": "YWxpY2U", "key": "{}"}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "a.example", "userName": "alice", "userHandle": "Ym9i", "key": "{}"}},
                  {{"type": "api-key", "username": {{"value": "api-u"}}, "url": {{"value": "https://api.a.example"}}, "expiryDate": {{"value": "2027-12-31"}}}},
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "ACME:SSO", "username": "alice"}}
                ]
              }},
              {{
                "id": "it-f224",
                "title": "API Plus SSH",
                "credentials": [
                  {{"type": "api-key", "key": {{"value": "sk-live-1"}}}},
                  {{"type": "ssh-key", "privateKey": "-----BEGIN PRIVATE KEY-----\nTESTSSH\n-----END PRIVATE KEY-----"}}
                ]
              }},
              {{
                "id": "it-f226",
                "title": "Expiry Only API",
                "credentials": [
                  {{"type": "api-key", "expiryDate": {{"value": "2028-01-01"}}}}
                ]
              }}
            ]
          }}]
        }}"#,
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
    );
    let prev_r8 = reg.parse_for_provider("cxf", "r8.cxf", r8_cxf.as_bytes()).unwrap();
    assert!(prev_r8.summary.warnings.iter().any(|w| w.contains("duplicate_passkey_user_handle_conflict")));
    assert!(prev_r8.summary.warnings.iter().any(|w| w.contains("android_app_scope")));
    assert_eq!(prev_r8.summary.warnings[0], "credential_not_imported");

    let f225_item = prev_r8.items.iter().find(|i| i.title == "R8 Mixed").unwrap();
    let f225_fields: Vec<&MigratedExtraField> = f225_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(f225_fields.iter().any(|f| f.value == "api-u"));
    assert!(f225_fields.iter().any(|f| f.value == "https://api.a.example"));
    assert!(f225_fields.iter().any(|f| f.value == "2027-12-31"));
    // F229: ACME:SSO issuer MUST NOT corrupt account `alice`!
    let parsed_colon_otp = keyfold_crypto::parse_otp_input(&f225_item.totp_secret).unwrap();
    assert_eq!(parsed_colon_otp.issuer.as_deref(), Some("ACME:SSO"));
    assert_eq!(parsed_colon_otp.account.as_deref(), Some("alice"));

    let f224_item = prev_r8.items.iter().find(|i| i.title == "API Plus SSH").unwrap();
    assert_eq!(f224_item.item_kind, "apiCredential");
    assert!(f224_item.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.contains("TESTSSH")));

    let f226_item = prev_r8.items.iter().find(|i| i.title == "Expiry Only API").unwrap();
    assert_eq!(f226_item.item_kind, "apiCredential");
    assert_eq!(f226_item.dev_meta.expires_at, "2028-01-01");

    // Round 9 core regressions:
    // F234 (Normal Login with custom section "Keyfold Server"/"Keyfold Database" & concealed `host`),
    // F237 (`secure_shred_export_file` refuses hardlinked `.cxf` leaving backup intact),
    // F238 (duplicate passkey merges complementary UV / non-UV HMAC without false conflict),
    // F245 (API `validFrom`), F246 (2nd keyless API provider), F247 (Wi-Fi security & hidden),
    // F248 (SSH creationDate / expiryDate / keyGenerationSource)!
    let login_fake_server = MigratedVaultItem {
        source_id: "r9-f234".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Login Named Keyfold Server".to_string(),
        domains: vec!["portal.r9.example".to_string()],
        username: "alice".to_string(),
        password: "PortalPw!9".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![MigratedFieldSection {
            name: "Keyfold Server".to_string(),
            fields: vec![MigratedExtraField {
                field_type: "password".to_string(),
                label: "host".to_string(),
                value: "HiddenHostSecret!9".to_string(),
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            }],
        }],
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exp_r9_rt = providers::cxf::export_items_to_cxf_json("Keyfold", &[login_fake_server], 1765904000);
    let back_r9_rt = reg.parse_for_provider("cxf", "r9-rt.cxf", exp_r9_rt.as_bytes()).unwrap();
    let f234_back = back_r9_rt.items.iter().find(|i| i.title == "Login Named Keyfold Server").unwrap();
    assert_eq!(f234_back.item_kind, "login");
    assert_eq!(f234_back.domains, vec!["portal.r9.example".to_string()]);
    assert!(f234_back.sections.iter().any(|s| {
        s.name == "Keyfold Server"
            && s.fields.iter().any(|f| f.label == "host" && f.field_type == "password" && f.value == "HiddenHostSecret!9")
    }));

    let r9_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765904001,
          "accounts": [{{
            "id": "acc-r9",
            "collections": [],
            "items": [
              {{
                "id": "it-f238",
                "title": "R9 Complementary HMAC",
                "scope": {{"urls": ["https://hmac-r9.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{}", "rpId": "hmac-r9.example", "userName": "alice", "userHandle": "YQ", "key": "{}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "AQIDBA"}}}}}},
                  {{"type": "passkey", "credentialId": "{}", "rpId": "hmac-r9.example", "userName": "alice", "userHandle": "YQ", "key": "{}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "AQIDBA", "credWithoutUV": "BQYHCA"}}}}}}
                ]
              }},
              {{
                "id": "it-f245-f246",
                "title": "R9 Multi API",
                "credentials": [
                  {{"type": "api-key", "key": {{"value": "sk-1"}}, "validFrom": {{"value": "2026-01-01"}}}},
                  {{"type": "api-key", "keyType": {{"value": "Cloudflare"}}, "url": {{"value": "https://api.cf.example"}}}}
                ]
              }},
              {{
                "id": "it-f247",
                "title": "R9 Office WiFi",
                "credentials": [
                  {{"type": "wifi", "ssid": {{"value": "CorpNet"}}, "passphrase": {{"value": "WifiSecret!"}}, "networkSecurityType": {{"value": "WPA3"}}, "hidden": {{"value": "true"}}}}
                ]
              }},
              {{
                "id": "it-f248",
                "title": "R9 SSH Meta",
                "credentials": [
                  {{"type": "ssh-key", "privateKey": "-----BEGIN PRIVATE KEY-----\nSSH9\n-----END PRIVATE KEY-----", "creationDate": {{"value": "2026-01-10"}}, "expiryDate": {{"value": "2027-01-10"}}, "keyGenerationSource": {{"value": "ssh-keygen"}}}}
                ]
              }}
            ]
          }}]
        }}"#,
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
    );
    let prev_r9 = reg.parse_for_provider("cxf", "r9.cxf", r9_cxf.as_bytes()).unwrap();
    assert!(prev_r9.summary.warnings.is_empty(), "Compatible HMAC parts must merge without a warning (F238)");
    let f238_item = prev_r9.items.iter().find(|i| i.title == "R9 Complementary HMAC").unwrap();
    assert_eq!(f238_item.passkeys[0].hmac_secret, "AQIDBA:BQYHCA");
    let f245_item = prev_r9.items.iter().find(|i| i.title == "R9 Multi API").unwrap();
    let f245_fields: Vec<&MigratedExtraField> = f245_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(f245_fields.iter().any(|f| f.label == "API Valid From" && f.value == "2026-01-01"));
    assert!(f245_fields.iter().any(|f| f.label == "API Key 2 Provider" && f.value == "Cloudflare"));
    let f247_item = prev_r9.items.iter().find(|i| i.title == "R9 Office WiFi").unwrap();
    let f247_fields: Vec<&MigratedExtraField> = f247_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(f247_fields.iter().any(|f| f.label == "Wi-Fi Security" && f.value == "WPA3"));
    assert!(f247_fields.iter().any(|f| f.label == "Wi-Fi Hidden" && f.value == "true"));
    let f248_item = prev_r9.items.iter().find(|i| i.title == "R9 SSH Meta").unwrap();
    let f248_fields: Vec<&MigratedExtraField> = f248_item.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(f248_fields.iter().any(|f| f.label == "SSH Creation Date" && f.value == "2026-01-10"));
    assert!(f248_fields.iter().any(|f| f.label == "SSH Expiry Date" && f.value == "2027-01-10"));
    assert!(f248_fields.iter().any(|f| f.label == "SSH Generation Source" && f.value == "ssh-keygen"));

    #[cfg(unix)]
    {
        let tmp_dir = std::env::temp_dir().join(format!("kf-r9-hardlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let orig = tmp_dir.join("export.cxf");
        let backup = tmp_dir.join("backup.cxf");
        std::fs::write(&orig, b"important-backup-data").unwrap();
        std::fs::hard_link(&orig, &backup).unwrap();
        assert!(secure_shred_export_file(&orig).is_err(), "Hardlinked .cxf MUST refuse in-place shred (`F237`)");
        assert_eq!(std::fs::read(&backup).unwrap(), b"important-backup-data");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    // Round 10 core regressions (`F252`, `F254`, `F255`, `F259`):
    assert_eq!(count_fsutil_hardlink_lines(b"\\Users\\alice\\export.cxf\r\n"), Some(1));
    assert_eq!(
        count_fsutil_hardlink_lines(b"\\Users\\alice\\export.cxf\r\n\\Users\\alice\\backup.cxf\r\n"),
        Some(2)
    );
    assert_eq!(count_fsutil_hardlink_lines(b"   \r\n"), None);

    let r10_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765905000,
          "accounts": [
            {{"id": "bad-acc", "userName": "BrokenAcc"}},
            {{
              "id": "ok-acc",
              "collections": [],
              "items": [
                {{
                  "id": "f252",
                  "title": "Custom OTP Scope",
                  "scope": {{"urls": ["https://site-a.example"]}},
                  "credentials": [
                    {{"type": "custom-fields", "label": "2FA", "fields": [{{"label": "Code", "fieldType": "totp", "value": "JBSWY3DPEHPK3PXP"}}]}},
                    {{"type": "passkey", "credentialId": "{}", "rpId": "site-b.example", "userName": "alice", "userHandle": "YQ", "key": "{}"}}
                  ]
                }},
                {{
                  "id": "f254-f259",
                  "title": "Malformed And Punycode",
                  "scope": {{"urls": ["https://xn--pple-43d.com"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": {{"value": "u"}}, "password": {{"value": "p"}}}},
                    {{"unexpected": "missing-type", "secret": "lost"}}
                  ]
                }}
              ]
            }}
          ]
        }}"#,
        base64url_encode(&pk_a.credential_id),
        base64url_encode(pk_a.private_key_pkcs8.as_der()),
    );
    let prev_r10 = reg.parse_for_provider("cxf", "r10.cxf", r10_cxf.as_bytes()).unwrap();
    let f252_primary = prev_r10.items.iter().find(|i| i.title == "Custom OTP Scope").unwrap();
    assert_eq!(
        f252_primary.domains,
        vec!["site-a.example".to_string()],
        "Custom-field OTP MUST isolate site-a.example from passkey RP site-b.example (`F252`)"
    );
    assert!(f252_primary.passkeys.is_empty());
    assert!(prev_r10.items.iter().any(|i| i.domains == vec!["site-b.example".to_string()] && i.passkeys.len() == 1));
    assert!(prev_r10.summary.warnings.iter().any(|w| w.contains("malformed_account_items")));
    assert!(prev_r10.summary.warnings.iter().any(|w| w.contains("malformed_credential")));
    assert!(prev_r10.summary.warnings.iter().any(|w| w.contains("invalid_url_scope")));
    assert_eq!(prev_r10.summary.warnings[0], "credential_not_imported");

    // `F259` for Apple CSV: rejected Punycode URL emits `invalid_url_scope` warning!
    let csv_puny = "Title,URL,Username,Password,Notes,OTPAuth\nBadHost,https://xn--githb-9ua.com,alice,pw,,\n";
    let prev_csv_r10 = reg.parse_for_provider("apple_passwords", "apple.csv", csv_puny.as_bytes()).unwrap();
    assert!(prev_csv_r10.summary.warnings.iter().any(|w| w.contains("invalid_url_scope")));
    assert!(!prev_csv_r10.summary.warnings.iter().any(|w| w == "credential_not_imported"));

    // Round 11 core regressions (`F269`, `F271`, `F274`, `F278`):
    // (a) `F269`: Server without `dev_meta.host` (only domain or neither) MUST stay `server` after CXF roundtrip!
    let hostless_srv_with_dom = MigratedVaultItem {
        source_id: "srv-hostless-dom".to_string(),
        source_vault: "Infra".to_string(),
        source_category: "Server".to_string(),
        item_kind: "server".to_string(),
        title: "Bastion Domain Only".to_string(),
        domains: vec!["bastion.r11.internal".to_string()],
        username: "root".to_string(),
        password: "ServerOnlyPw!11".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![],
        passkeys: vec![],
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let hostless_srv_empty = MigratedVaultItem {
        source_id: "srv-hostless-empty".to_string(),
        source_vault: "Infra".to_string(),
        source_category: "Server".to_string(),
        item_kind: "server".to_string(),
        title: "Bare Server".to_string(),
        domains: vec![],
        username: "ops".to_string(),
        password: "BareServerPw!11".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![],
        passkeys: vec![],
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    // (b) `F278`: Exported TOTPs with colon boundary ambiguity (`ACME:SSO`/`alice` vs `ACME`/`SSO:alice`)
    //     and case-only account differences (`Alice` vs `alice`) MUST NOT collide during dedup!
    let multi_totp_item = MigratedVaultItem {
        source_id: "totp-boundary-r11".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Colon TOTP Dedup R11".to_string(),
        domains: vec!["totp-r11.example".to_string()],
        username: "alice".to_string(),
        password: "Pw!".to_string(),
        totp_secret: "otpauth://totp/ACME%3ASSO:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME%3ASSO&algorithm=SHA1&digits=6&period=30".to_string(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![MigratedFieldSection {
            name: String::new(),
            fields: vec![
                MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "Second".to_string(),
                    value: "otpauth://totp/ACME:SSO%3Aalice?secret=JBSWY3DPEHPK3PXP&issuer=ACME&algorithm=SHA1&digits=6&period=30".to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                },
                MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "ThirdCase".to_string(),
                    value: "otpauth://totp/ACME:SSO%3AAlice?secret=JBSWY3DPEHPK3PXP&issuer=ACME&algorithm=SHA1&digits=6&period=30".to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                },
            ],
        }],
        passkeys: vec![],
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let r11_exported = providers::cxf::export_items_to_cxf_json(
        "R11",
        &[hostless_srv_with_dom, hostless_srv_empty, multi_totp_item],
        1_765_906_000,
    );
    let r11_back = reg
        .parse_for_provider("cxf", "r11-rt.cxf", r11_exported.as_bytes())
        .unwrap();
    let srv_dom_back = r11_back.items.iter().find(|i| i.title == "Bastion Domain Only").unwrap();
    assert_eq!(srv_dom_back.item_kind, "server", "Hostless Server with domain MUST NOT become Login (`F269`)");
    assert_eq!(srv_dom_back.dev_meta.host, "bastion.r11.internal");
    let srv_bare_back = r11_back.items.iter().find(|i| i.title == "Bare Server").unwrap();
    assert_eq!(srv_bare_back.item_kind, "server", "Bare Server MUST NOT become Login (`F269`)");
    let totp_back = r11_back.items.iter().find(|i| i.title == "Colon TOTP Dedup R11").unwrap();
    let totp_count = totp_back
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .filter(|f| f.field_type == "otp")
        .count();
    assert_eq!(totp_count, 3, "All 3 distinct issuer/account TOTPs MUST survive export dedup (`F278`)");

    // (c) `F271`: Malformed `custom-fields` (`fields` is object OR non-empty nested field value)
    //     MUST emit `unsupported_credential_skipped` warnings to block source-file auto-shred!
    let r11_malformed_cxf = r#"{
      "version": {"major": 1, "minor": 0},
      "exporterDisplayName": "Test",
      "timestamp": 1765906001,
      "accounts": [{
        "id": "a",
        "collections": [],
        "items": [{
          "id": "f271",
          "title": "Malformed Custom Fields",
          "scope": {"urls": ["https://f271.example"]},
          "credentials": [
            {"type": "basic-auth", "username": {"value": "alice"}, "password": {"value": "GoodPw!1"}},
            {"type": "custom-fields", "label": "BrokenObj", "fields": {"k": "lost-secret"}},
            {"type": "custom-fields", "label": "NestedVal", "fields": [{"label": "Secret", "fieldType": "concealed-string", "value": {"nested": "lost-2"}}]}
          ]
        }]
      }]
    }"#;
    let prev_r11_bad = reg
        .parse_for_provider("cxf", "r11-bad.cxf", r11_malformed_cxf.as_bytes())
        .unwrap();
    assert!(
        prev_r11_bad.summary.warnings.iter().any(|w| w.contains("malformed_custom_fields")),
        "Non-array custom-fields `fields` MUST emit warning (`F271`): {:?}",
        prev_r11_bad.summary.warnings
    );
    assert!(
        prev_r11_bad.summary.warnings.iter().any(|w| w.contains("malformed_custom_field")),
        "Unparseable nested custom field value MUST emit warning (`F271`): {:?}",
        prev_r11_bad.summary.warnings
    );

    // Round 12 core regressions (`F280`, `F282`, `F283`, `F284`, `F288`, `F293`):
    let r12_pk = keyfold_crypto::create_passkey_credential("r12-hmac.example", true).unwrap();
    let r12_cid = base64url_encode(&r12_pk.credential_id);
    let r12_key = base64url_encode(r12_pk.private_key_pkcs8.as_der());
    let r12_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765907000,
          "accounts": [{{
            "id": "a",
            "collections": [],
            "items": [
              {{
                "id": "f280",
                "title": "Dual Scoped BasicAuth",
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a-r12.example"], "username": {{"value": "u1"}}, "password": {{"value": "PwA!12"}}}},
                  {{"type": "basic-auth", "urls": ["https://b-r12.example"], "username": {{"value": "u2"}}, "password": {{"value": "PwB!12"}}}}
                ]
              }},
              {{
                "id": "f282",
                "title": "ThirdParty Concealed Username",
                "credentials": [
                  {{"type": "custom-fields", "label": "Keyfold Secure Note", "fields": [{{"label": "username", "fieldType": "concealed-string", "value": "SecretShouldStayHidden"}}]}}
                ]
              }},
              {{
                "id": "f283-f284",
                "title": "Malformed Hmac And Ssh",
                "scope": {{"urls": ["https://r12-hmac.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r12_cid}", "rpId": "r12-hmac.example", "userName": "alice", "userHandle": "YQ", "key": "{r12_key}", "fido2Extensions": {{"hmacCredentials": {{"credWithUV": {{"nested": "bad"}}}}}}}},
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": {{"nested": "bad-ssh"}}, "publicKey": "ssh-ed25519 PUB"}}
                ]
              }},
              {{
                "id": "f288",
                "title": "Per Component HMAC Merge",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r12_cid}", "rpId": "r12-hmac.example", "userName": "alice", "userHandle": "YQ", "key": "{r12_key}", "fido2Extensions": {{"hmacCredentials": {{"credWithUV": "AQIDBA"}}}}}},
                  {{"type": "passkey", "credentialId": "{r12_cid}", "rpId": "r12-hmac.example", "userName": "alice", "userHandle": "YQ", "key": "{r12_key}", "fido2Extensions": {{"hmacCredentials": {{"credWithUV": "BQYHCA", "credWithoutUV": "CQoLDA"}}}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev_r12 = reg.parse_for_provider("cxf", "r12.cxf", r12_cxf.as_bytes()).unwrap();
    // `F280` + `B2`: Primary Login stays scoped to `a-r12.example`; secondary basic-auth stays as
    // protected Additional Login 2 fields without widening primary `domains`!
    let f280_primary = prev_r12.items.iter().find(|i| i.title == "Dual Scoped BasicAuth").unwrap();
    assert_eq!(f280_primary.domains, vec!["a-r12.example".to_string()]);
    assert_eq!(f280_primary.password, "PwA!12");
    assert!(f280_primary.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "u2"));
    assert!(f280_primary.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "PwB!12"));
    // `F282`: Third-party concealed-string `"username"` MUST NOT become plaintext top-level username!
    let f282_item = prev_r12
        .items
        .iter()
        .find(|i| i.title == "ThirdParty Concealed Username")
        .unwrap();
    assert!(f282_item.username.is_empty(), "Concealed field MUST NOT promote to plaintext username (`F282`)");
    assert!(
        f282_item
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == "password" && f.value == "SecretShouldStayHidden"),
        "Concealed field MUST remain a protected password field (`F282`)"
    );
    // `F283` + `F284`: Malformed non-string HMAC & nested SSH privateKey MUST emit warnings!
    assert!(prev_r12.summary.warnings.iter().any(|w| w.contains("invalid_hmac_secret")));
    assert!(prev_r12.summary.warnings.iter().any(|w| w.contains("malformed_ssh_private_key")));
    // `F288` + `B2`: Conflicting UV on duplicate passkey warns & poisons/refuses the passkey atomically!
    assert!(prev_r12.summary.warnings.iter().any(|w| w.contains("duplicate_passkey_hmac_conflict")));
    assert!(prev_r12.items.iter().all(|i| i.title != "Per Component HMAC Merge"));

    // `F293`: Exported CXF preserves existing passkey created/last-used timestamps instead of export time!
    let old_pk_item = MigratedVaultItem {
        source_id: "f293-ts".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Passkey".to_string(),
        item_kind: "login".to_string(),
        title: "Old Passkey Timestamps".to_string(),
        domains: vec!["r12-hmac.example".to_string()],
        username: "alice".to_string(),
        password: String::new(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![],
        passkeys: vec![MigratedPasskey {
            credential_id: r12_cid,
            rp_id: "r12-hmac.example".to_string(),
            rp_name: "R12".to_string(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            user_handle: "YQ".to_string(),
            private_key_pkcs8: r12_key,
            cose_algorithm: -7,
            created_at_ms: 1_700_000_000_000,
            last_used_at_ms: 1_700_050_000_000,
            origin: "https://r12-hmac.example".to_string(),
            hmac_secret: String::new(),
        }],
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported_r12 = providers::cxf::export_items_to_cxf_json("R12", &[old_pk_item], 1_765_907_000);
    let reimported_r12 = reg
        .parse_for_provider("cxf", "r12-ts.cxf", exported_r12.as_bytes())
        .unwrap();
    let ts_pk = &reimported_r12.items[0].passkeys[0];
    assert_eq!(ts_pk.created_at_ms, 1_700_000_000_000, "Passkey created_at_ms MUST NOT reset to export time (`F293`)");
    assert_eq!(ts_pk.last_used_at_ms, 1_700_050_000_000, "Passkey last_used_at_ms MUST NOT reset to export time (`F293`)");

    // Round 13 core regressions (`F294`, `F295`, `F296`, `F297`, `F300`, `F303`, `F304`):
    let r13_pk1 = keyfold_crypto::create_passkey_credential("r13-case.example", true).unwrap();
    let r13_pk2 = keyfold_crypto::create_passkey_credential("r13-case.example", true).unwrap();
    let r13_cid1 = base64url_encode(&r13_pk1.credential_id);
    let r13_key1 = base64url_encode(r13_pk1.private_key_pkcs8.as_der());
    let r13_cid2 = base64url_encode(&r13_pk2.credential_id);
    let r13_key2 = base64url_encode(r13_pk2.private_key_pkcs8.as_der());
    let r13_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765908000,
          "accounts": [{{
            "id": "a",
            "collections": [],
            "items": [
              {{
                "id": "f294",
                "title": "Union Scope Dual BasicAuth",
                "scope": {{"urls": ["https://a-r13.example", "https://b-r13.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a-r13.example"], "username": {{"value": "ua"}}, "password": {{"value": "PwA!13"}}}},
                  {{"type": "basic-auth", "urls": ["https://b-r13.example"], "username": {{"value": "ub"}}, "password": {{"value": "PwB!13"}}}}
                ]
              }},
              {{
                "id": "f295",
                "title": "Malformed Creds Container",
                "credentials": {{"type": "basic-auth", "password": {{"value": "LostSecret"}}}}
              }},
              {{
                "id": "f296-bad",
                "title": "Malformed Fido2 Ext",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r13_cid1}", "rpId": "r13-case.example", "userName": "alice", "userHandle": "YQ", "key": "{r13_key1}", "fido2Extensions": ["not-an-object"]}}
                ]
              }},
              {{
                "id": "f296-unknown",
                "title": "Unknown Fido2 Ext",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r13_cid2}", "rpId": "r13-case.example", "userName": "bob", "userHandle": "Yg", "key": "{r13_key2}", "fido2Extensions": {{"credBlob": "AQID"}}}}
                ]
              }},
              {{
                "id": "f297",
                "title": "Unknown Cred Concealed Field",
                "credentials": [
                  {{"type": "software-license", "activation": {{"fieldType": "concealed-string", "value": "HIDDEN-KEY-13"}}, "totpBackup": {{"fieldType": "totp", "value": "JBSWY3DPEHPK3PXP"}}}}
                ]
              }},
              {{
                "id": "f300",
                "title": "Case Distinct Passkeys",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r13_cid1}", "rpId": "r13-case.example", "userName": "Alice", "userHandle": "QQ", "key": "{r13_key1}"}},
                  {{"type": "passkey", "credentialId": "{r13_cid2}", "rpId": "r13-case.example", "userName": "alice", "userHandle": "YQ", "key": "{r13_key2}"}}
                ]
              }},
              {{
                "id": "f303",
                "title": "Malformed URL Scope",
                "scope": {{"urls": "https://not-an-array.example"}},
                "credentials": [
                  {{"type": "basic-auth", "urls": [{{"href": "https://nested-bad.example"}}], "username": {{"value": "u"}}, "password": {{"value": "P!1"}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev_r13 = reg
        .parse_for_provider("cxf", "r13.cxf", r13_cxf.as_bytes())
        .unwrap();
    // `F294` + `B2`: Primary keeps `PwA!13` and secondary stays in `Additional Login 2` fields.
    let f294_primary = prev_r13
        .items
        .iter()
        .find(|i| i.title == "Union Scope Dual BasicAuth")
        .unwrap();
    assert_eq!(f294_primary.password, "PwA!13");
    assert!(f294_primary.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "ub"));
    assert!(f294_primary.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "PwB!13"));
    // `F295`: Non-array `credentials` container MUST emit warning.
    assert!(
        prev_r13
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("malformed_credentials_container")),
        "Non-array credentials MUST warn (`F295`): {:?}",
        prev_r13.summary.warnings
    );
    // `F296`: Non-object `fido2Extensions` and unrecognized non-empty extension keys MUST warn.
    assert!(
        prev_r13
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("malformed_fido2_extensions")),
        "Non-object fido2Extensions MUST warn (`F296`): {:?}",
        prev_r13.summary.warnings
    );
    assert!(
        prev_r13
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("unsupported_fido2_extension:credBlob")),
        "Unrecognized FIDO2 extension MUST warn (`F296`): {:?}",
        prev_r13.summary.warnings
    );
    // `F297` + `B3`: Unrecognized `software-license` credential is skipped cleanly with warning (zero plaintext leak).
    assert!(prev_r13.items.iter().all(|i| i.title != "Unknown Cred Concealed Field"));
    assert!(prev_r13.summary.warnings.iter().any(|w| w.ends_with(":software-license")));
    // `F300`: Case-distinct passkeys (`Alice` vs `alice`) MUST split into two separate items!
    let f300_items: Vec<_> = prev_r13
        .items
        .iter()
        .filter(|i| i.source_id.starts_with("f300:"))
        .collect();
    assert_eq!(
        f300_items.len(),
        2,
        "Alice and alice passkeys MUST split into two distinct items (`F300`): {f300_items:?}"
    );
    assert!(f300_items.iter().any(|i| i.username == "Alice"));
    assert!(f300_items.iter().any(|i| i.username == "alice"));
    // `F303`: Non-array `scope.urls` and non-string `basic-auth.urls` entry MUST warn.
    let url_warns = prev_r13
        .summary
        .warnings
        .iter()
        .filter(|w| w.contains("Malformed URL Scope:invalid_url_scope"))
        .count();
    assert!(
        url_warns >= 2,
        "Malformed scope.urls and basic-auth.urls MUST both emit invalid_url_scope (`F303`): {:?}",
        prev_r13.summary.warnings
    );

    // `F304`: Pure Title + URL Login (empty username/password/passkeys) roundtrips losslessly!
    let title_url_login = MigratedVaultItem {
        source_id: "f304-bookmark".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Portal Bookmark".to_string(),
        domains: vec!["portal-r13.example".to_string()],
        username: String::new(),
        password: String::new(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![],
        passkeys: vec![],
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported_r13 = providers::cxf::export_items_to_cxf_json("R13", &[title_url_login], 1_765_908_000);
    let reimported_r13 = reg
        .parse_for_provider("cxf", "r13-bookmark.cxf", exported_r13.as_bytes())
        .unwrap();
    assert_eq!(reimported_r13.items.len(), 1, "Pure title+URL Login MUST survive CXF roundtrip (`F304`)");
    assert_eq!(reimported_r13.items[0].item_kind, "login");
    assert_eq!(reimported_r13.items[0].title, "Portal Bookmark");
    assert_eq!(reimported_r13.items[0].domains, vec!["portal-r13.example".to_string()]);

    // Round 14 core regressions (`F309`, `F310`, `F314`, `F316`, `F322`, `F325`):
    let r14_pk1 = keyfold_crypto::create_passkey_credential("r14.example", true).unwrap();
    let r14_pk2 = keyfold_crypto::create_passkey_credential("r14.example", true).unwrap();
    let r14_cid1 = base64url_encode(&r14_pk1.credential_id);
    let r14_key1 = base64url_encode(r14_pk1.private_key_pkcs8.as_der());
    let r14_cid2 = base64url_encode(&r14_pk2.credential_id);
    let r14_key2 = base64url_encode(r14_pk2.private_key_pkcs8.as_der());
    let r14_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "Test",
          "timestamp": 1765909000,
          "accounts": [{{
            "id": "a",
            "collections": [],
            "items": [
              {{
                "id": "f309-cap",
                "title": "Capitalized Passkey",
                "credentials": [
                  {{"type": "Passkey", "credentialId": "{r14_cid1}", "rpId": "r14.example", "userName": "cap", "userHandle": "YQ", "key": "{r14_key1}"}}
                ]
              }},
              {{
                "id": "f309-unknown",
                "title": "Unknown Passkey Payload",
                "credentials": [
                  {{"type": "vendor-fido-cred", "credentialId": "{r14_cid2}", "rpId": "r14.example", "key": "{r14_key2}"}}
                ]
              }},
              {{
                "id": "f310",
                "title": "Concealed BasicAuth Username",
                "scope": {{"urls": ["https://bank-r14.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"fieldType": "concealed-string", "value": "99887766"}}, "password": {{"fieldType": "concealed-string", "value": "BankPw!14"}}}}
                ]
              }},
              {{
                "id": "f314",
                "title": "Multi Passkey With Subdomain Scope",
                "scope": {{"urls": ["https://login.r14.example", "https://unrelated-r14.org"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r14_cid1}", "rpId": "r14.example", "userName": "alice", "userHandle": "YQ", "key": "{r14_key1}"}},
                  {{"type": "passkey", "credentialId": "{r14_cid2}", "rpId": "r14.example", "userName": "bob", "userHandle": "Yg", "key": "{r14_key2}"}}
                ]
              }},
              {{
                "id": "f316",
                "title": "HMAC Alias Null Plus Fallback",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{r14_cid1}", "rpId": "r14.example", "userName": "hmac14", "userHandle": "YQ", "key": "{r14_key1}", "fido2Extensions": {{"hmacCredentials": null, "hmacSecret": "AQIDBA", "hmac-secret": {{"credWithoutUV": "CQoLDA", "unknownExtra": "warn-me"}}}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev_r14 = reg
        .parse_for_provider("cxf", "r14.cxf", r14_cxf.as_bytes())
        .unwrap();
    // `F309`: Capitalized `"Passkey"` parses as real passkey; unknown passkey-shaped cred is blocked from custom fields!
    let f309_cap = prev_r14
        .items
        .iter()
        .find(|i| i.title == "Capitalized Passkey")
        .unwrap();
    assert_eq!(f309_cap.passkeys.len(), 1);
    assert!(
        prev_r14
            .items
            .iter()
            .flat_map(|i| i.sections.iter())
            .flat_map(|s| s.fields.iter())
            .all(|f| f.value != r14_key2),
        "Unrecognized passkey private key MUST NEVER land in custom fields (`F309`)"
    );
    assert!(
        prev_r14
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("unrecognized_passkey_payload")),
        "Unrecognized passkey payload MUST warn (`F309`): {:?}",
        prev_r14.summary.warnings
    );
    // `F310`: Concealed basic-auth username MUST stay in protected password field, NOT plaintext username!
    let f310_item = prev_r14
        .items
        .iter()
        .find(|i| i.title == "Concealed BasicAuth Username")
        .unwrap();
    assert!(f310_item.username.is_empty(), "Concealed username MUST NOT populate plaintext username (`F310`)");
    assert!(
        f310_item
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == "password" && f.value == "99887766"),
        "Concealed username MUST be preserved in protected field (`F310`)"
    );
    // `F314`: Split multi-account passkeys preserve PSL-matching `login.r14.example` AND warn on `unrelated-r14.org`!
    let f314_splits: Vec<_> = prev_r14
        .items
        .iter()
        .filter(|i| i.source_id.starts_with("f314:"))
        .collect();
    assert_eq!(f314_splits.len(), 2);
    assert!(
        f314_splits
            .iter()
            .all(|i| i.domains == vec!["login.r14.example".to_string()]),
        "Split passkey items MUST preserve PSL-matching subdomain scope (`F314`): {f314_splits:?}"
    );
    assert!(
        prev_r14
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("unassigned_url_scope")),
        "Unassigned unrelated scope URL MUST emit warning (`F314`): {:?}",
        prev_r14.summary.warnings
    );
    // `F316`: `hmacCredentials: null` does NOT shadow `hmacSecret`; merges across aliases & warns on unknown inner field!
    let f316_item = prev_r14
        .items
        .iter()
        .find(|i| i.title == "HMAC Alias Null Plus Fallback")
        .unwrap();
    assert_eq!(f316_item.passkeys[0].hmac_secret, "AQIDBA:CQoLDA");
    assert!(
        prev_r14
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("unsupported_hmac_field:unknownExtra")),
        "Unknown HMAC inner field MUST warn (`F316`): {:?}",
        prev_r14.summary.warnings
    );

    // `F322` + `F325`: Title-only Login, Title+Notes Login, and `noteFormat: "env"` Secure Note all roundtrip faithfully!
    let r14_roundtrip_items = vec![
        MigratedVaultItem {
            source_id: "f322-title-only".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title: "Draft Title Only Login".to_string(),
            domains: vec![],
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![],
            passkeys: vec![],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "f322-title-notes".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title: "Notes Only Login".to_string(),
            domains: vec![],
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: "Pending SSO setup".to_string(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![],
            passkeys: vec![],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        {
            let mut env_meta = MigratedDevMeta::default();
            env_meta.note_format = "env".to_string();
            MigratedVaultItem {
                source_id: "f325-env-note".to_string(),
                source_vault: "Personal".to_string(),
                source_category: "Secure Note".to_string(),
                item_kind: "secureNote".to_string(),
                title: "Prod Env File".to_string(),
                domains: vec![],
                username: String::new(),
                password: String::new(),
                totp_secret: String::new(),
                notes: "API_KEY=secret123".to_string(),
                is_favorite: false,
                dev_meta: env_meta,
                sections: vec![],
                passkeys: vec![],
                source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
            }
        },
    ];
    let exported_r14 =
        providers::cxf::export_items_to_cxf_json("R14", &r14_roundtrip_items, 1_765_909_000);
    let reimported_r14 = reg
        .parse_for_provider("cxf", "r14-rt.cxf", exported_r14.as_bytes())
        .unwrap();
    let rt_title_only = reimported_r14
        .items
        .iter()
        .find(|i| i.title == "Draft Title Only Login")
        .expect("Title-only Login MUST survive CXF roundtrip (`F322`)");
    assert_eq!(rt_title_only.item_kind, "login");
    let rt_title_notes = reimported_r14
        .items
        .iter()
        .find(|i| i.title == "Notes Only Login")
        .expect("Title+notes Login MUST survive CXF roundtrip (`F322`)");
    assert_eq!(rt_title_notes.item_kind, "login");
    assert_eq!(rt_title_notes.notes, "Pending SSO setup");
    let rt_env_note = reimported_r14
        .items
        .iter()
        .find(|i| i.title == "Prod Env File")
        .expect("Env Secure Note MUST survive CXF roundtrip (`F325`)");
    assert_eq!(rt_env_note.item_kind, "secureNote");
    assert_eq!(rt_env_note.dev_meta.note_format, "env");

    // Round 15 core regressions (`F326`, `F329`, `F332`, `F334`, `F338`):
    let r15_cxf = r#"{
      "version": {"major": 1, "minor": 0},
      "exporterDisplayName": "Test",
      "timestamp": 1765910000,
      "accounts": [{
        "id": "a",
        "collections": [],
        "items": [
          {
            "id": "f326",
            "title": "Concealed API Metadata",
            "credentials": [
              {
                "type": "api-key",
                "username": {"fieldType": "concealed-string", "value": "SECRET_AK_ID"},
                "keyType": {"fieldType": "concealed-string", "value": "SECRET_PROVIDER"},
                "key": {"fieldType": "concealed-string", "value": "SECRET_SK_VAL"}
              }
            ]
          },
          {
            "id": "f329-null",
            "title": "Wifi Null Plus Passphrase",
            "credentials": [
              {"type": "wifi", "ssid": "OfficeNet", "networkSecret": null, "passphrase": "RealWifiPassword!15"}
            ]
          },
          {
            "id": "f329-conflict",
            "title": "Wifi Conflicting Aliases",
            "credentials": [
              {"type": "wifi", "ssid": "LabNet", "networkSecret": "PassA!15", "password": "PassB!15"}
            ]
          },
          {
            "id": "f338",
            "title": "Wrapped Array Credential",
            "credentials": [
              {"basicAuthentication": {"_0": [{"password": "LostPassword!15"}]}}
            ]
          }
        ]
      }]
    }"#;
    let prev_r15 = reg
        .parse_for_provider("cxf", "r15.cxf", r15_cxf.as_bytes())
        .unwrap();
    // `F326`: Concealed `api-key.username` & `keyType` MUST stay in protected password fields!
    let f326_item = prev_r15
        .items
        .iter()
        .find(|i| i.title == "Concealed API Metadata")
        .unwrap();
    assert_eq!(f326_item.item_kind, "apiCredential");
    assert!(f326_item.username.is_empty(), "Concealed API username MUST NOT become plaintext (`F326`)");
    assert!(f326_item.dev_meta.provider.is_empty(), "Concealed API keyType MUST NOT become plaintext provider (`F326`)");
    assert!(
        f326_item
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == "password" && f.value == "SECRET_AK_ID"),
        "Concealed API username MUST remain protected (`F326`)"
    );
    assert!(
        f326_item
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == "password" && f.value == "SECRET_PROVIDER"),
        "Concealed API provider MUST remain protected (`F326`)"
    );
    // `F329`: `networkSecret: null` MUST NOT shadow `passphrase`; conflicting aliases MUST warn!
    let f329_null = prev_r15
        .items
        .iter()
        .find(|i| i.title == "Wifi Null Plus Passphrase")
        .unwrap();
    assert!(
        f329_null
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == "password" && f.value == "RealWifiPassword!15"),
        "null networkSecret MUST NOT shadow passphrase (`F329`)"
    );
    assert!(
        prev_r15
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("conflicting_wifi_secret")),
        "Conflicting Wi-Fi secret aliases MUST warn (`F329`): {:?}",
        prev_r15.summary.warnings
    );
    // `F338`: Non-object unwrapped credential MUST warn and NOT produce empty Login!
    assert!(
        prev_r15
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("Wrapped Array Credential:malformed_credential")),
        "Non-object wrapped credential MUST warn (`F338`): {:?}",
        prev_r15.summary.warnings
    );
    assert!(
        prev_r15.items.iter().all(|i| i.title != "Wrapped Array Credential"),
        "Non-object wrapped credential MUST NOT become empty Login (`F338`)"
    );

    // `F332` + `F334`: Unconvertible SHA512 OTP URI exports as concealed field (NOT fake SHA1 TOTP!),
    // and title-only API Credential survives CXF roundtrip!
    let r15_rt_items = vec![
        MigratedVaultItem {
            source_id: "f332-sha512".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title: "SHA512 OTP Login".to_string(),
            domains: vec!["sha512-r15.example".to_string()],
            username: "u".to_string(),
            password: "p".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![MigratedFieldSection {
                name: String::new(),
                fields: vec![MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "SHA512 OTP".to_string(),
                    value: "otpauth://totp/Corp:u?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=8&period=30".to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                }],
            }],
            passkeys: vec![],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "f334-title-api".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "API Key".to_string(),
            item_kind: "apiCredential".to_string(),
            title: "Draft Title Only API".to_string(),
            domains: vec![],
            username: String::new(),
            password: String::new(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![],
            passkeys: vec![],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
    ];
    let exported_r15 =
        providers::cxf::export_items_to_cxf_json("R15", &r15_rt_items, 1_765_910_000);
    assert!(
        !exported_r15.contains(r#""type":"totp""#),
        "Unsupported SHA512 OTP URI MUST NOT export as fake SHA1 TOTP (`F332`): {exported_r15}"
    );
    let reimported_r15 = reg
        .parse_for_provider("cxf", "r15-rt.cxf", exported_r15.as_bytes())
        .unwrap();
    let rt_sha512 = reimported_r15
        .items
        .iter()
        .find(|i| i.title == "SHA512 OTP Login")
        .unwrap();
    assert!(rt_sha512.totp_secret.is_empty());
    assert!(
        rt_sha512
            .sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .any(|f| f.field_type == "password" && f.value.contains("algorithm=SHA512")),
        "Unconvertible SHA512 OTP URI MUST survive as protected field (`F332`)"
    );
    let rt_title_api = reimported_r15
        .items
        .iter()
        .find(|i| i.title == "Draft Title Only API")
        .expect("Title-only API Credential MUST survive CXF roundtrip (`F334`)");
    assert_eq!(rt_title_api.item_kind, "apiCredential");
}

#[test]
fn cxf_r16_concealed_note_genpw_aliases_batch_pk_conflict_hmac_alg_totp_uri_and_multi_migration() {
    let reg = MigrationRegistry::default();
    let pk_a = keyfold_crypto::create_passkey_credential("r16-conflict.example", true).unwrap();
    let pk_b = keyfold_crypto::create_passkey_credential("r16-conflict.example", true).unwrap();
    let cid_shared = base64url_encode(&pk_a.credential_id);
    let key_a = base64url_encode(pk_a.private_key_pkcs8.as_der());
    let key_b = base64url_encode(pk_b.private_key_pkcs8.as_der());
    let pk_hmac = keyfold_crypto::create_passkey_credential("r16-hmac.example", true).unwrap();
    let cid_hmac = base64url_encode(&pk_hmac.credential_id);
    let key_hmac = base64url_encode(pk_hmac.private_key_pkcs8.as_der());
    let uv_b64 = base64url_encode(&[0x44u8; 32]);

    // F341: concealed-string note.content -> protected field (never plaintext `notes`)
    // F344: generated-password with `value: null, password: "secret"` AND conflicting aliases
    // F345: cross-item same `(rpId, credentialId)` with differing private keys -> dropped_credential warning
    // F347: unsupported `hmacCredentials.algorithm: "sha-512"` -> warn & isolate (do NOT merge into sha-256!)
    // F348: valid `totp` with `algorithm: "sha512"` -> preserved as protected `otpauth://totp/...&algorithm=SHA512`
    // F350: `totp` with `otpauth://` URI secret & string digits/period -> preserves params; invalid outer warns
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterName": "R16Test",
          "timestamp": 1765911000,
          "accounts": [{{
            "id": "acc-r16",
            "collections": [],
            "items": [
              {{
                "id": "i-note",
                "title": "Secret Note R16",
                "credentials": [
                  {{"type": "note", "content": {{"fieldType": "concealed-string", "value": "top-secret-note-body"}}}}
                ]
              }},
              {{
                "id": "i-genpw-null",
                "title": "GenPw Null Alias",
                "credentials": [
                  {{"type": "generated-password", "value": null, "password": "from-password-alias"}}
                ]
              }},
              {{
                "id": "i-genpw-conflict",
                "title": "GenPw Conflict",
                "credentials": [
                  {{"type": "generated-password", "value": "gen-val-1", "password": "gen-val-2"}}
                ]
              }},
              {{
                "id": "i-pk-1",
                "title": "Conflict PK 1",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_shared}", "rpId": "r16-conflict.example", "userName": "alice", "userHandle": "YQ", "key": "{key_a}"}}
                ]
              }},
              {{
                "id": "i-pk-2",
                "title": "Conflict PK 2",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_shared}", "rpId": "r16-conflict.example", "userName": "alice", "userHandle": "YQ", "key": "{key_b}"}}
                ]
              }},
              {{
                "id": "i-hmac-sha512",
                "title": "HMAC SHA512 Isolated",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_hmac}", "rpId": "r16-hmac.example", "userName": "bob", "userHandle": "Yg", "key": "{key_hmac}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-512", "credWithUV": "{uv_b64}"}}}}}}
                ]
              }},
              {{
                "id": "i-totp-sha512",
                "title": "CXP SHA512 TOTP",
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "sha512", "digits": 6, "period": 30, "issuer": "AppleCXP", "username": "alice"}}
                ]
              }},
              {{
                "id": "i-totp-uri",
                "title": "URI Params TOTP",
                "credentials": [
                  {{"type": "totp", "secret": "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"}}
                ]
              }},
              {{
                "id": "i-totp-str-params",
                "title": "String Params TOTP",
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "algorithm": "sha256", "digits": "8", "period": "60"}}
                ]
              }},
              {{
                "id": "i-totp-bad-digits",
                "title": "Bad String Digits",
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "digits": "abc"}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let preview = reg.parse_for_provider("cxf", "r16.cxf", cxf.as_bytes()).unwrap();

    // F341: concealed note must NOT be in plaintext `notes`
    let note_it = preview.items.iter().find(|i| i.title == "Secret Note R16").unwrap();
    assert!(!note_it.notes.contains("top-secret-note-body"));
    assert!(
        note_it
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "top-secret-note-body"),
        "Concealed note.content MUST be stored as protected field (`F341`)"
    );

    // F344: null `value` falls through to `password`, conflicting aliases preserve both & warn
    let gp_null = preview.items.iter().find(|i| i.title == "GenPw Null Alias").unwrap();
    assert_eq!(gp_null.password, "from-password-alias");
    let gp_conf = preview.items.iter().find(|i| i.title == "GenPw Conflict").unwrap();
    assert_eq!(gp_conf.password, "gen-val-1");
    assert!(gp_conf.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "gen-val-2"));
    assert!(preview.summary.warnings.iter().any(|w| w.contains("conflicting_generated_password")));

    // F345: cross-item conflicting private keys warn `dropped_credential:...:conflicting_passkey_private_key`
    assert!(
        preview
            .summary
            .warnings
            .iter()
            .any(|w| w.starts_with("dropped_credential:") && w.contains("conflicting_passkey_private_key")),
        "Cross-item passkey private key conflict MUST emit dropped_credential warning (`F345`): {:?}",
        preview.summary.warnings
    );

    // F347: sha-512 HMAC must NOT be merged into `hmac_secret` (and passkey itself still imports!)
    let hmac_it = preview.items.iter().find(|i| i.title == "HMAC SHA512 Isolated").unwrap();
    assert_eq!(hmac_it.passkeys.len(), 1);
    assert!(hmac_it.passkeys[0].hmac_secret.is_empty(), "Unsupported sha-512 HMAC MUST NOT be merged (`F347`)");
    assert!(preview.summary.warnings.iter().any(|w| w.contains("unsupported_hmac_algorithm")));

    // F348: valid SHA512 TOTP preserved as protected `otpauth://totp/...&algorithm=SHA512` field
    let sha512_it = preview.items.iter().find(|i| i.title == "CXP SHA512 TOTP").unwrap();
    assert!(sha512_it.totp_secret.is_empty());
    assert!(
        sha512_it
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains("algorithm=SHA512") && f.value.contains("JBSWY3DPEHPK3PXP")),
        "SHA512 TOTP MUST be preserved as protected field (`F348`): {:?}",
        sha512_it.sections
    );

    // F350: URI params & string digits/period preserved; malformed outer digits warns & preserves raw secret
    let uri_it = preview.items.iter().find(|i| i.title == "URI Params TOTP").unwrap();
    assert!(uri_it.totp_secret.contains("algorithm=SHA256") && uri_it.totp_secret.contains("digits=8") && uri_it.totp_secret.contains("period=60"));
    let str_it = preview.items.iter().find(|i| i.title == "String Params TOTP").unwrap();
    assert!(str_it.totp_secret.contains("algorithm=SHA256") && str_it.totp_secret.contains("digits=8") && str_it.totp_secret.contains("period=60"));
    let bad_it = preview.items.iter().find(|i| i.title == "Bad String Digits").unwrap();
    assert!(bad_it.totp_secret.is_empty());
    assert!(preview.summary.warnings.iter().any(|w| w == "review_input:partial_totp:Bad String Digits"));

    // F351: Multi-account `otpauth-migration://` exports ALL TOTP entries (never dropping account #2!)
    fn build_mig_entry(secret: &[u8], name: &str, issuer: &str, otp_type: u8) -> Vec<u8> {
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
    let e1 = build_mig_entry(&[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef], "Corp:alice", "Corp", 2);
    let e2 = build_mig_entry(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30], "Bank:bob", "Bank", 2);
    let mut payload_two = Vec::new();
    payload_two.push(0x0a);
    payload_two.push(e1.len() as u8);
    payload_two.extend_from_slice(&e1);
    payload_two.push(0x0a);
    payload_two.push(e2.len() as u8);
    payload_two.extend_from_slice(&e2);
    let two_uri = format!("otpauth-migration://offline?data={}", base64url_encode(&payload_two));

    // Mixed TOTP + HOTP migration URI must fall back to preserving original protected URI!
    let e_hotp = build_mig_entry(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30], "Legacy:hotp", "Legacy", 1);
    let mut payload_hotp = Vec::new();
    payload_hotp.push(0x0a);
    payload_hotp.push(e1.len() as u8);
    payload_hotp.extend_from_slice(&e1);
    payload_hotp.push(0x0a);
    payload_hotp.push(e_hotp.len() as u8);
    payload_hotp.extend_from_slice(&e_hotp);
    let hotp_uri = format!("otpauth-migration://offline?data={}", base64url_encode(&payload_hotp));

    let mig_items = vec![
        MigratedVaultItem {
            source_id: "mig-two".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title: "Multi GA Export".to_string(),
            domains: vec!["ga-two.example".to_string()],
            username: "alice".to_string(),
            password: "pw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![MigratedFieldSection {
                name: String::new(),
                fields: vec![MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "GA Multi".to_string(),
                    value: two_uri,
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                }],
            }],
            passkeys: vec![],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
        MigratedVaultItem {
            source_id: "mig-hotp".to_string(),
            source_vault: "Personal".to_string(),
            source_category: "Login".to_string(),
            item_kind: "login".to_string(),
            title: "Mixed HOTP GA Export".to_string(),
            domains: vec!["ga-hotp.example".to_string()],
            username: "bob".to_string(),
            password: "pw".to_string(),
            totp_secret: String::new(),
            notes: String::new(),
            is_favorite: false,
            dev_meta: MigratedDevMeta::default(),
            sections: vec![MigratedFieldSection {
                name: String::new(),
                fields: vec![MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "GA Mixed".to_string(),
                    value: hotp_uri.clone(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                }],
            }],
            passkeys: vec![],
            source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
        },
    ];
    let exported_mig = providers::cxf::export_items_to_cxf_json("R16", &mig_items, 1_765_911_001);
    let re_mig = reg.parse_for_provider("cxf", "r16-mig.cxf", exported_mig.as_bytes()).unwrap();
    let back_two = re_mig.items.iter().find(|i| i.title == "Multi GA Export").unwrap();
    let otp_count_two = back_two
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .count();
    assert_eq!(otp_count_two, 2, "Both accounts from multi-entry otpauth-migration MUST export (`F351`)");
    let back_hotp = re_mig.items.iter().find(|i| i.title == "Mixed HOTP GA Export").unwrap();
    assert!(
        back_hotp
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == hotp_uri),
        "Mixed TOTP+HOTP otpauth-migration MUST preserve original protected URI (`F351`)"
    );
}

#[test]
fn cxf_r17_cross_item_passkey_conflicts_totp_outer_merge_basic_auth_aliases_and_apple_csv_multi_otp() {
    let reg = MigrationRegistry::default();
    let pk_uh = keyfold_crypto::create_passkey_credential("uh.r17.example", true).unwrap();
    let pk_hm = keyfold_crypto::create_passkey_credential("hm.r17.example", true).unwrap();
    let pk_comp = keyfold_crypto::create_passkey_credential("comp.r17.example", true).unwrap();

    // Helper for multi-entry `otpauth-migration://` protobuf
    fn build_mig_entry(secret: &[u8], name: &str, issuer: &str, otp_type: u8) -> Vec<u8> {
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
    let e1 = build_mig_entry(&[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef], "Corp:alice", "Corp", 2);
    let e2 = build_mig_entry(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30], "Bank:bob", "Bank", 2);
    let mut payload_two = Vec::new();
    payload_two.push(0x0a);
    payload_two.push(e1.len() as u8);
    payload_two.extend_from_slice(&e1);
    payload_two.push(0x0a);
    payload_two.push(e2.len() as u8);
    payload_two.extend_from_slice(&e2);
    let two_uri = format!("otpauth-migration://offline?data={}", base64url_encode(&payload_two));

    let e_hotp = build_mig_entry(&[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30], "Legacy:hotp", "Legacy", 1);
    let mut payload_hotp = Vec::new();
    payload_hotp.push(0x0a);
    payload_hotp.push(e1.len() as u8);
    payload_hotp.extend_from_slice(&e1);
    payload_hotp.push(0x0a);
    payload_hotp.push(e_hotp.len() as u8);
    payload_hotp.extend_from_slice(&e_hotp);
    let hotp_uri = format!("otpauth-migration://offline?data={}", base64url_encode(&payload_hotp));

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "R17Test",
          "timestamp": 1765912000,
          "accounts": [{{
            "id": "acc-r17",
            "collections": [],
            "items": [
              {{
                "id": "uh-1",
                "title": "UH Item 1",
                "scope": {{"urls": ["https://uh.r17.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{uh_cid}", "rpId": "uh.r17.example", "userName": "alice", "userHandle": "YWxpY2U", "key": "{uh_key}"}}
                ]
              }},
              {{
                "id": "uh-2",
                "title": "UH Item 2",
                "scope": {{"urls": ["https://uh.r17.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{uh_cid}", "rpId": "uh.r17.example", "userName": "alice", "userHandle": "Ym9i", "key": "{uh_key}"}}
                ]
              }},
              {{
                "id": "hm-1",
                "title": "HMAC Conflict 1",
                "scope": {{"urls": ["https://hm.r17.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{hm_cid}", "rpId": "hm.r17.example", "userName": "alice", "userHandle": "YQ", "key": "{hm_key}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "AQIDBA"}}}}}}
                ]
              }},
              {{
                "id": "hm-2",
                "title": "HMAC Conflict 2",
                "scope": {{"urls": ["https://hm.r17.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{hm_cid}", "rpId": "hm.r17.example", "userName": "alice", "userHandle": "YQ", "key": "{hm_key}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "BQYHCA"}}}}}}
                ]
              }},
              {{
                "id": "comp-1",
                "title": "HMAC Comp 1",
                "scope": {{"urls": ["https://comp.r17.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{comp_cid}", "rpId": "comp.r17.example", "userName": "alice", "userHandle": "YQ", "key": "{comp_key}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithUV": "AQIDBA"}}}}}}
                ]
              }},
              {{
                "id": "comp-2",
                "title": "HMAC Comp 2",
                "scope": {{"urls": ["https://comp.r17.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{comp_cid}", "rpId": "comp.r17.example", "userName": "alice", "userHandle": "YQ", "key": "{comp_key}", "fido2Extensions": {{"hmacCredentials": {{"algorithm": "sha-256", "credWithoutUV": "BQYHCA"}}}}}}
                ]
              }},
              {{
                "id": "ba-null",
                "title": "BasicAuth Null Alias",
                "scope": {{"urls": ["https://ba1.r17.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": null, "userName": {{"value": "bob"}}, "password": {{"value": "Pw!1"}}}}
                ]
              }},
              {{
                "id": "ba-conflict",
                "title": "BasicAuth Conflict Alias",
                "scope": {{"urls": ["https://ba2.r17.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "alice"}}, "userName": {{"value": "charlie"}}, "password": {{"value": "Pw!2"}}}}
                ]
              }},
              {{
                "id": "totp-merge",
                "title": "TOTP URI Outer Merge",
                "scope": {{"urls": ["https://totp1.r17.example"]}},
                "credentials": [
                  {{"type": "totp", "secret": "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP", "algorithm": "sha256", "digits": 8, "period": 60}}
                ]
              }},
              {{
                "id": "totp-conflict",
                "title": "TOTP URI Outer Conflict",
                "scope": {{"urls": ["https://totp2.r17.example"]}},
                "credentials": [
                  {{"type": "totp", "secret": "otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&digits=6", "digits": 8, "period": 60}}
                ]
              }},
              {{
                "id": "custom-multi-otp",
                "title": "Custom Multi OTP Migration",
                "scope": {{"urls": ["https://totp3.r17.example"]}},
                "credentials": [
                  {{"type": "custom-fields", "label": "2FA", "fields": [{{"label": "Imported GA", "fieldType": "totp", "value": "{two_uri}"}}]}}
                ]
              }}
            ]
          }}]
        }}"#,
        uh_cid = base64url_encode(&pk_uh.credential_id),
        uh_key = base64url_encode(pk_uh.private_key_pkcs8.as_der()),
        hm_cid = base64url_encode(&pk_hm.credential_id),
        hm_key = base64url_encode(pk_hm.private_key_pkcs8.as_der()),
        comp_cid = base64url_encode(&pk_comp.credential_id),
        comp_key = base64url_encode(pk_comp.private_key_pkcs8.as_der()),
        two_uri = two_uri,
    );

    let prev = reg.parse_for_provider("cxf", "r17.cxf", cxf.as_bytes()).unwrap();

    // B1: Cross-item CXF items convert independently without cross-item metadata backfill or
    // non-key conflict warnings; only cross-item private-key conflicts trigger warnings.
    assert!(
        !prev.summary.warnings.iter().any(|w| w.contains("comp.r17.example")),
        "Complementary cross-item UV+noUV HMAC MUST NOT warn (`B1`): {:?}",
        prev.summary.warnings
    );

    // F370: `username: null` falls through to `userName: "bob"`; conflicting aliases keep both & warn!
    let ba_null = prev.items.iter().find(|i| i.title == "BasicAuth Null Alias").unwrap();
    assert_eq!(ba_null.username, "bob");
    let ba_conf = prev.items.iter().find(|i| i.title == "BasicAuth Conflict Alias").unwrap();
    assert_eq!(ba_conf.username, "alice");
    assert!(ba_conf.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "charlie"));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("conflicting_basic_auth_username")));

    // F368: URI secret + non-conflicting outer params merges cleanly; conflicting outer params warns & preserves full config!
    let totp_merge = prev.items.iter().find(|i| i.title == "TOTP URI Outer Merge").unwrap();
    assert!(
        totp_merge.totp_secret.contains("algorithm=SHA256")
            && totp_merge.totp_secret.contains("digits=8")
            && totp_merge.totp_secret.contains("period=60"),
        "Non-conflicting outer TOTP params MUST merge into URI (`F368`): {}",
        totp_merge.totp_secret
    );
    let totp_conf = prev.items.iter().find(|i| i.title == "TOTP URI Outer Conflict").unwrap();
    assert!(totp_conf.totp_secret.is_empty());
    assert!(
        totp_conf
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains("digits=6") && f.value.contains("digits=8")),
        "Conflicting URI + outer TOTP params MUST preserve full config as protected field (`F368`)"
    );
    assert!(prev.summary.warnings.iter().any(|w| w.contains("conflicting_totp_params")));

    // F369: Custom-fields multi-account `otpauth-migration://` expands ALL accounts!
    let custom_multi = prev.items.iter().find(|i| i.title == "Custom Multi OTP Migration").unwrap();
    let custom_otp_count = custom_multi
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .count();
    assert_eq!(custom_otp_count, 2, "Custom-fields multi-account otpauth-migration MUST expand both accounts (`F369`)");

    // F369: Apple Passwords CSV multi-account `otpauth-migration://` expands ALL accounts, and mixed HOTP preserves protected URI!
    let apple_csv = format!(
        "Title,URL,Username,Password,Notes,OTPAuth\nTwoTotp,https://ga.example,alice,pw,,{two_uri}\nMixedHotp,https://hotp.example,bob,pw,,{hotp_uri}\n"
    );
    let csv_prev = reg
        .parse_for_provider("apple_passwords", "apple-r17.csv", apple_csv.as_bytes())
        .unwrap();
    let csv_two = csv_prev.items.iter().find(|i| i.title == "TwoTotp").unwrap();
    let csv_otp_count = csv_two
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .count();
    assert_eq!(csv_otp_count, 2, "Apple CSV multi-account otpauth-migration MUST expand both accounts (`F369`)");
    let csv_hotp = csv_prev.items.iter().find(|i| i.title == "MixedHotp").unwrap();
    assert!(csv_hotp.totp_secret.is_empty());
    assert!(
        csv_hotp
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == hotp_uri),
        "Apple CSV mixed TOTP+HOTP migration URI MUST preserve protected URI verbatim (`F369`)"
    );
}

#[test]
fn cxf_r18_explicit_server_database_passkey_isolation_and_full_api_ssh_alias_protection() {
    let reg = MigrationRegistry::default();
    let pk_srv = keyfold_crypto::create_passkey_credential("ops.r18.example", true).unwrap();
    let pk_db = keyfold_crypto::create_passkey_credential("db.r18.example", true).unwrap();
    let meta_srv_id = base64url_encode(b"keyfold.meta.server");
    let meta_db_id = base64url_encode(b"keyfold.meta.database");

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "R18Test",
          "timestamp": 1765913000,
          "accounts": [{{
            "id": "acc-r18",
            "collections": [],
            "items": [
              {{
                "id": "srv-pk",
                "title": "Prod Bastion",
                "scope": {{"urls": ["https://ops.r18.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "root"}}, "password": {{"value": "ServerRootSecret!18"}}}},
                  {{"type": "custom-fields", "id": "{meta_srv_id}", "label": "Keyfold Server", "fields": [
                    {{"label": "itemKind", "fieldType": "string", "value": "server"}},
                    {{"label": "host", "fieldType": "string", "value": "10.18.0.1"}}
                  ]}},
                  {{"type": "passkey", "credentialId": "{srv_cid}", "rpId": "ops.r18.example", "userName": "ops_web", "userHandle": "b3Bz", "key": "{srv_key}"}}
                ]
              }},
              {{
                "id": "db-pk",
                "title": "Orders DB",
                "scope": {{"urls": ["https://db.r18.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"value": "pgadmin"}}, "password": {{"value": "DbMasterSecret!18"}}}},
                  {{"type": "custom-fields", "id": "{meta_db_id}", "label": "Keyfold Database", "fields": [
                    {{"label": "host", "fieldType": "string", "value": "db.internal"}},
                    {{"label": "databaseName", "fieldType": "string", "value": "orders"}}
                  ]}},
                  {{"type": "passkey", "credentialId": "{db_cid}", "rpId": "db.r18.example", "userName": "db_web", "userHandle": "ZGI", "key": "{db_key}"}}
                ]
              }},
              {{
                "id": "api-alias-concealed",
                "title": "API Empty Primary Concealed Alias",
                "credentials": [
                  {{"type": "api-key", "key": {{"value": "sk-live-r18"}}, "username": {{"value": ""}}, "userName": {{"fieldType": "concealed-string", "value": "hidden-api-user"}}, "keyType": {{"value": "Stripe"}}, "provider": {{"value": "Cloudflare"}}}}
                ]
              }},
              {{
                "id": "ssh-alias-concealed",
                "title": "SSH Empty Comment Concealed Alias",
                "credentials": [
                  {{"type": "ssh-key", "privateKey": "-----BEGIN PRIVATE KEY-----\nR18SSH\n-----END PRIVATE KEY-----", "comment": {{"value": ""}}, "keyComment": {{"fieldType": "concealed-string", "value": "hidden-ssh-comment"}}}}
                ]
              }}
            ]
          }}]
        }}"#,
        srv_cid = base64url_encode(&pk_srv.credential_id),
        srv_key = base64url_encode(pk_srv.private_key_pkcs8.as_der()),
        db_cid = base64url_encode(&pk_db.credential_id),
        db_key = base64url_encode(pk_db.private_key_pkcs8.as_der()),
    );

    let prev = reg.parse_for_provider("cxf", "r18.cxf", cxf.as_bytes()).unwrap();

    // F383: Explicit Server & Database MUST keep `server`/`database` item_kind (NEVER become autofillable `login`)
    // and their passkeys MUST split into separate passkey-only `login` items!
    let srv_item = prev.items.iter().find(|i| i.title == "Prod Bastion").unwrap();
    assert_eq!(srv_item.item_kind, "server", "Explicit Server with passkey MUST remain `server` (`F383`)");
    assert_eq!(srv_item.password, "ServerRootSecret!18");
    assert!(srv_item.passkeys.is_empty());
    assert!(prev.items.iter().any(|i| i.item_kind == "login" && i.passkeys.iter().any(|p| p.rp_id == "ops.r18.example")));

    let db_item = prev.items.iter().find(|i| i.title == "Orders DB").unwrap();
    assert_eq!(db_item.item_kind, "database", "Explicit Database with passkey MUST remain `database` (`F383`)");
    assert_eq!(db_item.password, "DbMasterSecret!18");
    assert!(db_item.passkeys.is_empty());
    assert!(prev.items.iter().any(|i| i.item_kind == "login" && i.passkeys.iter().any(|p| p.rp_id == "db.r18.example")));

    // F389: Empty `username` skips to concealed `userName` (stored as protected field), conflicting
    // `keyType`/`provider` warns `dropped_credential`, and empty SSH `comment` skips to concealed `keyComment`!
    let api_it = prev.items.iter().find(|i| i.title == "API Empty Primary Concealed Alias").unwrap();
    assert!(api_it.username.is_empty());
    assert!(
        api_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "hidden-api-user"),
        "Concealed API `userName` after empty `username` MUST be preserved as protected field (`F389`)"
    );
    assert!(
        api_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "Cloudflare"),
        "Conflicting API provider alias MUST be preserved (`F389`)"
    );
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("conflicting_api_provider")),
        "Conflicting API provider aliases MUST warn (`F389`): {:?}",
        prev.summary.warnings
    );

    let ssh_it = prev.items.iter().find(|i| i.title == "SSH Empty Comment Concealed Alias").unwrap();
    assert!(
        ssh_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "hidden-ssh-comment"),
        "Concealed SSH `keyComment` after empty `comment` MUST be preserved as protected field (`F389`)"
    );
}

#[test]
fn cxf_r19_explicit_note_isolation_strict_url_scope_complementary_hmac_merge_and_aliases() {
    let reg = MigrationRegistry::default();
    let pk_note = keyfold_crypto::create_passkey_credential("note.r19.example", true).unwrap();
    let pk_hmac = keyfold_crypto::create_passkey_credential("hmac.r19.example", true).unwrap();
    let pk_alias = keyfold_crypto::create_passkey_credential("alias.r19.example", true).unwrap();

    let note_cid = base64url_encode(&pk_note.credential_id);
    let note_key = base64url_encode(pk_note.private_key_pkcs8.as_der());
    let hmac_cid = base64url_encode(&pk_hmac.credential_id);
    let hmac_key = base64url_encode(pk_hmac.private_key_pkcs8.as_der());
    let alias_cid = base64url_encode(&pk_alias.credential_id);
    let alias_key = base64url_encode(pk_alias.private_key_pkcs8.as_der());

    // F396: Strict URL scope parsing MUST NOT parse embedded `://` in query/path as the host,
    // and MUST reject non-host schemes (`javascript://`, `mailto:`, `android://`) & invalid ports!
    assert_eq!(
        crate::domain::normalize_domain_input(
            "login.example.com/start?continue=https://other.example/path"
        ),
        Ok("login.example.com".to_string()),
        "Scheme-less URL with embedded `://` in query MUST keep leading host, NEVER query host (`F396`)"
    );
    assert_eq!(
        crate::domain::normalize_domain_input(
            "https://login.example.com/start?continue=https://other.example/path"
        ),
        Ok("login.example.com".to_string())
    );
    assert!(crate::domain::normalize_domain_input("javascript://other.example/%0aalert(1)").is_err());
    assert!(crate::domain::normalize_domain_input("mailto:alice@other.example").is_err());
    assert!(crate::domain::normalize_domain_input("not a host https://other.example").is_err());
    assert!(crate::domain::normalize_domain_input("https:///other.example").is_err());
    assert!(crate::domain::normalize_domain_input("https://login.example.com:notaport/x").is_err());

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "R19Test",
          "timestamp": 1765919000,
          "accounts": [{{
            "id": "acc-r19",
            "collections": [],
            "items": [
              {{
                "id": "f393-note",
                "title": "Explicit Note With Passkey",
                "scope": {{"urls": ["https://note.r19.example"]}},
                "credentials": [
                  {{"type": "note", "content": {{"fieldType": "string", "value": "Sensitive note body"}}}},
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "NoteTOTP", "username": "noteuser"}},
                  {{"type": "passkey", "credentialId": "{note_cid}", "rpId": "note.r19.example", "userName": "alice", "userHandle": "YQ", "key": "{note_key}"}},
                  {{"type": "custom-fields", "id": "keyfold.meta.note", "label": "Keyfold Secure Note", "fields": [
                    {{"label": "noteFormat", "value": "markdown"}}
                  ]}}
                ]
              }},
              {{
                "id": "f396-scope",
                "title": "Query Redirect Scope",
                "scope": {{"urls": ["login.r19.example/start?continue=https://evil.r19.example/path", "mailto:user@evil.r19.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"fieldType": "string", "value": "u396"}}, "password": {{"fieldType": "concealed-string", "value": "pw396"}}}}
                ]
              }},
              {{
                "id": "f397-hmac-a",
                "title": "Complementary HMAC A",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{hmac_cid}", "rpId": "hmac.r19.example", "userName": "bob", "userHandle": "Yg", "key": "{hmac_key}", "fido2Extensions": {{"hmacCredentials": {{"credWithUV": "AQIDBA"}}}}}}
                ]
              }},
              {{
                "id": "f397-hmac-b",
                "title": "Complementary HMAC B",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{hmac_cid}", "rpId": "hmac.r19.example", "userName": "bob", "userHandle": "Yg", "key": "{hmac_key}", "fido2Extensions": {{"hmacCredentials": {{"credWithoutUV": "BwgJCg"}}}}}}
                ]
              }},
              {{
                "id": "f404-addr",
                "title": "Address Concealed Telephone Alias",
                "credentials": [
                  {{"type": "address", "streetAddress": {{"fieldType": "string", "value": "123 Main St"}}, "tel": null, "telephone": {{"fieldType": "concealed-string", "value": "+1-555-0199"}}}}
                ]
              }},
              {{
                "id": "f405-pk-alias",
                "title": "Passkey Blank Username Alias",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{alias_cid}", "rpId": "alias.r19.example", "username": "  ", "userName": "alice405", "userHandle": "YQ", "key": "{alias_key}"}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let prev = reg.parse_for_provider("cxf", "r19.cxf", cxf.as_bytes()).unwrap();

    // F393: Explicit Secure Note stays `secureNote` (keeping TOTP out of web AutoFill) and passkey splits out!
    let note_it = prev
        .items
        .iter()
        .find(|i| i.title == "Explicit Note With Passkey")
        .unwrap();
    assert_eq!(note_it.item_kind, "secureNote", "Explicit Note with passkey MUST remain `secureNote` (`F393`)");
    assert!(note_it.passkeys.is_empty());
    assert!(!note_it.totp_secret.is_empty());
    assert!(prev.items.iter().any(|i| i.item_kind == "login" && i.passkeys.iter().any(|p| p.rp_id == "note.r19.example")));

    // F396: Query redirect URL keeps `login.r19.example` (NEVER `evil.r19.example`) & rejects `mailto:` with warning!
    let scope_it = prev.items.iter().find(|i| i.title == "Query Redirect Scope").unwrap();
    assert_eq!(scope_it.domains, vec!["login.r19.example".to_string()]);
    assert!(prev.summary.warnings.iter().any(|w| w.contains("invalid_url_scope")));

    // B1: Cross-item CXF items convert independently (no cross-item HMAC backfill).
    let hmac_a = prev.items.iter().find(|i| i.title == "Complementary HMAC A").unwrap();
    let hmac_b = prev.items.iter().find(|i| i.title == "Complementary HMAC B").unwrap();
    assert_eq!(hmac_a.passkeys[0].hmac_secret, "AQIDBA");
    assert_eq!(hmac_b.passkeys[0].hmac_secret, ":BwgJCg");

    // F404: Address `tel: null` + concealed `telephone` MUST be preserved in protected password field!
    let addr_it = prev.items.iter().find(|i| i.title == "Address Concealed Telephone Alias").unwrap();
    assert!(
        addr_it
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "+1-555-0199"),
        "Concealed `telephone` after `tel: null` MUST be preserved (`F404`)"
    );

    // F405: Blank `"username": "  "` MUST skip to `"userName": "alice405"`!
    let alias_it = prev.items.iter().find(|i| i.title == "Passkey Blank Username Alias").unwrap();
    assert_eq!(alias_it.username, "alice405", "Blank username MUST fall back to userName (`F405`)");
    assert_eq!(alias_it.passkeys[0].user_name, "alice405");
}

#[test]
fn cxf_r20_explicit_api_note_genpw_multi_otp_identities_extensions_and_blank_aliases() {
    let reg = MigrationRegistry::default();
    let pk_api = keyfold_crypto::create_passkey_credential("api.r20.example", true).unwrap();
    let pk_cid = keyfold_crypto::create_passkey_credential("cid.r20.example", true).unwrap();
    let api_cid = base64url_encode(&pk_api.credential_id);
    let api_key = base64url_encode(pk_api.private_key_pkcs8.as_der());
    let cid_b64 = base64url_encode(&pk_cid.credential_id);
    let cid_key = base64url_encode(pk_cid.private_key_pkcs8.as_der());

    // Build a valid 2-account Google Authenticator `otpauth-migration://` protobuf payload:
    // Account 1: issuer="GitHub", name="GitHub:alice@gh", secret=10 bytes (0x48..0x51)
    // Account 2: issuer="Cloudflare", name="Cloudflare:ops@cf", secret=10 bytes (0x31..0x3A)
    fn encode_otp_entry(secret: &[u8], name: &str, issuer: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x0a);
        out.push(secret.len() as u8);
        out.extend_from_slice(secret);
        out.push(0x12);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(0x1a);
        out.push(issuer.len() as u8);
        out.extend_from_slice(issuer.as_bytes());
        // algorithm=1 (SHA1), digits=1 (6), type=2 (TOTP)
        out.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, 0x02]);
        out
    }
    let e1 = encode_otp_entry(b"ABCDEFGHIJ", "GitHub:alice@gh", "GitHub");
    let e2 = encode_otp_entry(b"1234567890", "Cloudflare:ops@cf", "Cloudflare");
    let mut proto = Vec::new();
    proto.push(0x0a);
    proto.push(e1.len() as u8);
    proto.extend_from_slice(&e1);
    proto.push(0x0a);
    proto.push(e2.len() as u8);
    proto.extend_from_slice(&e2);
    let mig_uri = format!("otpauth-migration://offline?data={}", base64url_encode(&proto));

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterDisplayName": "R20Test",
          "timestamp": 1765929000,
          "accounts": [{{
            "id": "acc-r20",
            "collections": [],
            "items": [
              {{
                "id": "f409-api",
                "title": "Explicit API With Passkey",
                "scope": {{"urls": ["https://api.r20.example"]}},
                "credentials": [
                  {{"type": "api-key", "key": "sk-r20-secret", "username": "ak-r20", "provider": "Stripe"}},
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "StripeAPI", "username": "ak-r20"}},
                  {{"type": "passkey", "credentialId": "{api_cid}", "rpId": "api.r20.example", "userName": "alice", "userHandle": "YQ", "key": "{api_key}"}},
                  {{"type": "custom-fields", "id": "keyfold.meta.api", "label": "Keyfold API", "fields": [
                    {{"label": "scope", "value": "read:write"}}
                  ]}}
                ]
              }},
              {{
                "id": "f410-note-genpw",
                "title": "Explicit Note With Generated Pw",
                "scope": {{"urls": ["https://note20.example"]}},
                "credentials": [
                  {{"type": "note", "content": {{"fieldType": "string", "value": "Recovery sheet"}}}},
                  {{"type": "generated-password", "password": {{"fieldType": "concealed-string", "value": "GenSecret!20"}}}},
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "Note20", "username": "n20"}},
                  {{"type": "custom-fields", "id": "keyfold.meta.note", "label": "Keyfold Secure Note", "fields": [
                    {{"label": "noteFormat", "value": "markdown"}}
                  ]}}
                ]
              }},
              {{
                "id": "f418-multi-otp",
                "title": "Multi Account Migration OTP",
                "scope": {{"urls": ["https://otp20.example"]}},
                "credentials": [
                  {{"type": "totp", "secret": "{mig_uri}", "issuer": "OuterWrapper", "username": "outer@wrap"}}
                ]
              }},
              {{
                "id": "f420-shared-ext",
                "title": "Shared Item With Extensions",
                "extensions": [{{"name": "shared", "accessors": ["team@example.com"]}}],
                "scope": {{"urls": ["https://shared20.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "u20", "password": "p20"}}
                ]
              }},
              {{
                "id": "f421-blank-cid",
                "title": "Blank CredentialId Alias",
                "credentials": [
                  {{"type": "passkey", "credentialId": "   ", "credentialID": "{cid_b64}", "rpId": "cid.r20.example", "userName": "alice20", "userHandle": "YQ", "key": "{cid_key}"}}
                ]
              }},
              {{
                "id": "f422-blank-totp-user",
                "title": "Blank TOTP Username Alias",
                "scope": {{"urls": ["https://totp20.example"]}},
                "credentials": [
                  {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP", "issuer": "Acme", "username": " ", "userName": "alice422"}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let prev = reg.parse_for_provider("cxf", "r20.cxf", cxf.as_bytes()).unwrap();

    // F409: Explicit `keyfold.meta.api` stays `apiCredential` & passkey splits out into Login!
    let api_it = prev.items.iter().find(|i| i.title == "Explicit API With Passkey").unwrap();
    assert_eq!(api_it.item_kind, "apiCredential", "Explicit API with passkey MUST remain `apiCredential` (`F409`)");
    assert!(api_it.passkeys.is_empty());
    assert!(prev.items.iter().any(|i| i.item_kind == "login" && i.passkeys.iter().any(|p| p.rp_id == "api.r20.example")));

    // F410: Explicit `keyfold.meta.note` + `generated-password` stays `secureNote` with protected field!
    let note_it = prev.items.iter().find(|i| i.title == "Explicit Note With Generated Pw").unwrap();
    assert_eq!(note_it.item_kind, "secureNote", "Explicit Note with generated-password MUST remain `secureNote` (`F410`)");
    assert!(
        note_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "GenSecret!20"),
        "Generated password on Secure Note MUST stay in protected custom field (`F410`)"
    );

    // F418: Multi-account `otpauth-migration://` MUST preserve each embedded account's own issuer & username!
    let otp_it = prev.items.iter().find(|i| i.title == "Multi Account Migration OTP").unwrap();
    assert!(otp_it.totp_secret.contains("GitHub") && otp_it.totp_secret.contains("alice"), "First OTP account MUST keep GitHub/alice (`F418`): {}", otp_it.totp_secret);
    assert!(!otp_it.totp_secret.contains("OuterWrapper"), "Outer issuer MUST NOT overwrite embedded multi-account OTP (`F418`)");
    assert!(
        otp_it
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "otp" && f.value.contains("Cloudflare") && f.value.contains("ops")),
        "Second OTP account MUST keep Cloudflare/ops (`F418`): {:?}",
        otp_it.sections
    );

    // F420: Non-empty item-level `extensions` MUST emit `unsupported_item_extension` warning!
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("unsupported_item_extension")),
        "Non-empty item-level extensions MUST warn (`F420`): {:?}",
        prev.summary.warnings
    );

    // F421: Blank `"credentialId": "   "` MUST fall back to `"credentialID"`!
    let cid_it = prev.items.iter().find(|i| i.title == "Blank CredentialId Alias").unwrap();
    assert_eq!(cid_it.passkeys.len(), 1, "Blank credentialId MUST fall back to credentialID (`F421`)");
    assert_eq!(cid_it.passkeys[0].credential_id, cid_b64);

    // F422: Blank TOTP `"username": " "` MUST fall back to `"userName": "alice422"`!
    let totp_alias_it = prev.items.iter().find(|i| i.title == "Blank TOTP Username Alias").unwrap();
    assert_eq!(totp_alias_it.username, "alice422", "Blank TOTP username MUST fall back to userName (`F422`)");
    assert!(totp_alias_it.totp_secret.contains("alice422"));
}

#[test]
fn cxf_r21_apple_csv_cols_hostless_db_cross_acct_col_address_roundtrip_pk_conflicts_and_otp_plus() {
    let reg = MigrationRegistry::default();

    // F427 + F434: Apple Passwords CSV:
    //  - recognizes `One-time password` column AND preserves literal `+` in URI path (`alice+work@example.com`)
    //  - emits shred-blocking `unrecognized_csv_column` warning for unconsumed non-empty columns!
    let csv = concat!(
        "Title,Website,Username,Password,One-time password,Recovery Codes\n",
        "Acme,https://acme.example,alice+work@example.com,Sec!21,\"otpauth://totp/Acme:alice+work@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme\",RC-9999\n"
    );
    let csv_prev = reg
        .parse_for_provider("apple_passwords", "1p-as-apple.csv", csv.as_bytes())
        .unwrap();
    assert_eq!(csv_prev.items.len(), 1);
    assert!(
        csv_prev.items[0].totp_secret.contains("alice%2Bwork")
            || csv_prev.items[0].totp_secret.contains("alice+work"),
        "Literal `+` in OTP URI path MUST NOT become space (`F434`): {}",
        csv_prev.items[0].totp_secret
    );
    let parsed_back = keyfold_crypto::parse_otp_input(&csv_prev.items[0].totp_secret).unwrap();
    assert_eq!(parsed_back.account.as_deref(), Some("alice+work@example.com"));
    assert!(
        csv_prev
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("unrecognized_csv_column:recovery codes")),
        "Unconsumed non-empty CSV column MUST emit warning (`F427`): {:?}",
        csv_prev.summary.warnings
    );

    // F430 + F431 + F432 + F433:
    let pk_ok = keyfold_crypto::create_passkey_credential("db.r21.example", true).unwrap();
    let pk_c1 = keyfold_crypto::create_passkey_credential("conf1.r21.example", true).unwrap();
    let pk_c2 = keyfold_crypto::create_passkey_credential("conf2.r21.example", true).unwrap();
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765920000,
          "accounts": [
            {{
              "id": "acc-A",
              "fullName": "Vault A",
              "collections": [
                {{
                  "id": "col-shared",
                  "title": "CrossVaultTarget",
                  "items": [
                    {{"item": "shared-id", "account": "acc-B"}},
                    {{"item": "missing-id", "account": "acc-B"}}
                  ]
                }}
              ],
              "items": [
                {{
                  "id": "shared-id",
                  "title": "Account A Same ID Item",
                  "credentials": [{{"type": "basic-auth", "username": "ua", "password": "pa"}}]
                }},
                {{
                  "id": "f430-hostless-db",
                  "title": "Metadata Only Hostless DB",
                  "credentials": [
                    {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                      {{"label": "dbEngine", "fieldType": "string", "value": "PostgreSQL"}},
                      {{"label": "databaseName", "fieldType": "string", "value": "ledger"}},
                      {{"label": "port", "fieldType": "string", "value": "5432"}}
                    ]}},
                    {{"type": "passkey", "credentialId": "{pk_ok_cid}", "rpId": "db.r21.example", "userName": "dba", "userHandle": "ZGI", "key": "{pk_ok_key}"}}
                  ]
                }},
                {{
                  "id": "f432-multi-addr",
                  "title": "Multi Address Item",
                  "credentials": [
                    {{"type": "address", "streetAddress": {{"fieldType": "string", "value": "1-1 Marunouchi"}}, "city": {{"fieldType": "string", "value": "Chiyoda"}}, "territory": {{"fieldType": "string", "value": "Tokyo"}}, "country": {{"fieldType": "string", "value": "JP"}}, "postalCode": {{"fieldType": "string", "value": "100-0005"}}, "tel": {{"fieldType": "string", "value": "+81-3-1111"}}}},
                    {{"type": "address", "streetAddress": {{"fieldType": "string", "value": "500 Congress Ave"}}, "city": {{"fieldType": "string", "value": "Austin"}}, "territory": {{"fieldType": "string", "value": "TX"}}, "country": {{"fieldType": "string", "value": "US"}}, "postalCode": {{"fieldType": "string", "value": "78701"}}, "telephone": {{"fieldType": "string", "value": "+1-512-2222"}}}}
                  ]
                }},
                {{
                  "id": "f433-conflict-pk",
                  "title": "Conflicting Passkey Aliases",
                  "credentials": [
                    {{"type": "passkey", "credentialId": "{pk_c1_cid}", "credentialID": "{pk_c2_cid}", "rpId": "conf1.r21.example", "userName": "u1", "userHandle": "dTE", "key": "{pk_c1_key}"}},
                    {{"type": "passkey", "credentialId": "{pk_c2_cid}", "rpId": "conf2.r21.example", "relyingPartyIdentifier": "other.r21.example", "userName": "u2", "userHandle": "dTI", "key": "{pk_c2_key}"}}
                  ]
                }}
              ]
            }},
            {{
              "id": "acc-B",
              "fullName": "Vault B",
              "collections": [],
              "items": [
                {{
                  "id": "shared-id",
                  "title": "Account B Target Item",
                  "credentials": [{{"type": "basic-auth", "username": "ub", "password": "pb"}}]
                }}
              ]
            }}
          ]
        }}"#,
        db_meta_id = base64url_encode(b"keyfold.meta.database"),
        pk_ok_cid = base64url_encode(&pk_ok.credential_id),
        pk_ok_key = base64url_encode(pk_ok.private_key_pkcs8.as_der()),
        pk_c1_cid = base64url_encode(&pk_c1.credential_id),
        pk_c1_key = base64url_encode(pk_c1.private_key_pkcs8.as_der()),
        pk_c2_cid = base64url_encode(&pk_c2.credential_id),
        pk_c2_key = base64url_encode(pk_c2.private_key_pkcs8.as_der()),
    );

    let prev = reg.parse_for_provider("cxf", "r21.cxf", cxf.as_bytes()).unwrap();

    // F430: Metadata-only hostless DB MUST be retained as `database` alongside split passkey!
    let db_it = prev
        .items
        .iter()
        .find(|i| i.title == "Metadata Only Hostless DB" && i.item_kind == "database")
        .expect("Metadata-only hostless Database MUST NOT be dropped (`F430`)");
    assert_eq!(db_it.dev_meta.db_engine, "PostgreSQL");
    assert_eq!(db_it.dev_meta.database_name, "ledger");
    assert_eq!(db_it.dev_meta.port, "5432");

    // F431: Cross-account LinkedItem MUST assign Account B's `shared-id` to `CrossVaultTarget`
    // while Account A's `shared-id` stays in `Vault A`, and dangling link MUST warn!
    let acct_a_item = prev.items.iter().find(|i| i.title == "Account A Same ID Item").unwrap();
    let acct_b_item = prev.items.iter().find(|i| i.title == "Account B Target Item").unwrap();
    assert_eq!(acct_a_item.source_vault, "Vault A", "Account A item MUST NOT be hijacked by cross-account link (`F431`)");
    assert_eq!(acct_b_item.source_vault, "CrossVaultTarget", "Account B item MUST inherit cross-account collection (`F431`)");
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("unresolved_collection_link")),
        "Unresolved collection link MUST warn (`F431`): {:?}",
        prev.summary.warnings
    );

    // F432: Multi-address CXF roundtrip preserves EVERY component (street, city, territory,
    // country, postalCode, tel) AND keeps each address's phone scoped to its own address!
    let addr_it = prev.items.iter().find(|i| i.title == "Multi Address Item").unwrap();
    let reexported = crate::providers::cxf::export_items_to_cxf_json(
        "Keyfold",
        std::slice::from_ref(addr_it),
        1765920001,
    );
    let reparsed = reg
        .parse_for_provider("cxf", "r21-roundtrip.cxf", reexported.as_bytes())
        .unwrap();
    let rt_addr = reparsed.items.iter().find(|i| i.title == "Multi Address Item").unwrap();
    let addr1_sec = rt_addr.sections.iter().find(|s| s.name == "Address").unwrap();
    let addr2_sec = rt_addr.sections.iter().find(|s| s.name == "Address 2").unwrap();
    assert!(addr1_sec.fields.iter().any(|f| f.field_type == "address" && f.value == "1-1 Marunouchi" && f.region == "Chiyoda" && f.postal == "100-0005"));
    assert!(addr1_sec.fields.iter().any(|f| f.label == "State" && f.value == "Tokyo"));
    assert!(addr1_sec.fields.iter().any(|f| f.label == "Country" && f.value == "JP"));
    assert!(addr1_sec.fields.iter().any(|f| f.field_type == "tel" && f.value == "+81-3-1111"));
    assert!(addr2_sec.fields.iter().any(|f| f.field_type == "address" && f.value == "500 Congress Ave" && f.region == "Austin" && f.postal == "78701"));
    assert!(addr2_sec.fields.iter().any(|f| f.label == "State" && f.value == "TX"));
    assert!(addr2_sec.fields.iter().any(|f| f.label == "Country" && f.value == "US"));
    assert!(addr2_sec.fields.iter().any(|f| f.field_type == "tel" && f.value == "+1-512-2222"));

    // F433: Conflicting `credentialId`/`credentialID` and `rpId`/`relyingPartyIdentifier` MUST reject & warn!
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("conflicting_passkey_credential_id")),
        "Conflicting credentialId/credentialID MUST warn (`F433`): {:?}",
        prev.summary.warnings
    );
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("conflicting_passkey_rp_id")),
        "Conflicting rpId/relyingPartyIdentifier MUST warn (`F433`): {:?}",
        prev.summary.warnings
    );
}

#[test]
fn cxf_r22_empty_basic_auth_isolation_otp_quotes_multi_col_pk_user_conflict_and_unknown_otp_type() {
    let reg = MigrationRegistry::default();

    // F444: Standalone OTP URI containing literal `'` (e.g. `issuer=O'Reilly&algorithm=SHA256&digits=8`)
    // MUST parse in full without truncating at `'` or `)`!
    let oreilly_uri =
        "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=O'Reilly&algorithm=SHA256&digits=8";
    let parsed_lossless = keyfold_crypto::parse_otp_inputs_lossless(oreilly_uri).unwrap();
    assert_eq!(parsed_lossless.len(), 1);
    assert_eq!(parsed_lossless[0].issuer.as_deref(), Some("O'Reilly"));
    assert_eq!(parsed_lossless[0].algorithm, keyfold_crypto::TotpAlgorithm::Sha256);
    assert_eq!(parsed_lossless[0].digits, 8);

    let apple_csv = format!(
        "Title,URL,Username,Password,Notes,OTPAuth\nO'Reilly,https://oreilly.example,alice,pw123,,\"{oreilly_uri}\"\n"
    );
    let csv_prev = reg
        .parse_for_provider("apple_passwords", "oreilly.csv", apple_csv.as_bytes())
        .unwrap();
    assert!(csv_prev.summary.warnings.is_empty());
    let csv_it = csv_prev.items.iter().find(|i| i.title == "O'Reilly").unwrap();
    let rt_otp = keyfold_crypto::parse_otp_input(&csv_it.totp_secret).unwrap();
    assert_eq!(rt_otp.issuer.as_deref(), Some("O'Reilly"));
    assert_eq!(rt_otp.algorithm, keyfold_crypto::TotpAlgorithm::Sha256);
    assert_eq!(rt_otp.digits, 8);

    // F449: `otpauth-migration://` entry with unknown `otp_type = 3` MUST be rejected in lossless mode!
    fn build_mig_entry(secret: &[u8], name: &str, issuer: &str, otp_type: u8) -> Vec<u8> {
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
    let e_ok = build_mig_entry(
        &[0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef],
        "Corp:alice",
        "Corp",
        2,
    );
    let e_unknown = build_mig_entry(
        &[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30],
        "Weird:bob",
        "Weird",
        3,
    );
    let mut payload_unk = Vec::new();
    payload_unk.push(0x0a);
    payload_unk.push(e_ok.len() as u8);
    payload_unk.extend_from_slice(&e_ok);
    payload_unk.push(0x0a);
    payload_unk.push(e_unknown.len() as u8);
    payload_unk.extend_from_slice(&e_unknown);
    let unk_uri = format!(
        "otpauth-migration://offline?data={}",
        base64url_encode(&payload_unk)
    );
    assert!(
        keyfold_crypto::parse_otp_inputs_lossless(&unk_uri).is_err(),
        "Unknown protobuf otp_type=3 MUST fail lossless migration parsing (`F449`)"
    );

    // F441 + F447 + F448:
    let pk_note = keyfold_crypto::create_passkey_credential("note-iso.r22.example", true).unwrap();
    let pk_conflict =
        keyfold_crypto::create_passkey_credential("user-conflict.r22.example", true).unwrap();
    let note_meta_id = base64url_encode(b"keyfold.meta.note");
    let cxf = format!(
        r#"{{
          "version": {{"major": 0, "minor": 1}},
          "exporterName": "R22Suite",
          "timestamp": 1765930000,
          "accounts": [
            {{
              "id": "acct-r22",
              "userName": "DefaultVault",
              "collections": [
                {{"id": "col-1", "title": "Work", "items": [{{"item": "multi-col-item"}}]}},
                {{"id": "col-2", "title": "Shared", "items": [{{"item": "multi-col-item"}}]}}
              ],
              "items": [
                {{
                  "id": "note-empty-ba",
                  "title": "Explicit Note With Empty BasicAuth",
                  "scope": {{"urls": ["https://note-iso.r22.example"]}},
                  "credentials": [
                    {{"type": "basic-auth"}},
                    {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP"}},
                    {{
                      "type": "passkey",
                      "credentialId": "{pk_note_cid}",
                      "rpId": "note-iso.r22.example",
                      "userName": "alice",
                      "userHandle": "YWxpY2U",
                      "key": "{pk_note_key}"
                    }},
                    {{
                      "type": "custom-fields",
                      "id": "{note_meta_id}",
                      "label": "Keyfold Secure Note",
                      "fields": [{{"id": "noteFormat", "label": "noteFormat", "fieldType": "string", "value": "markdown"}}]
                    }}
                  ]
                }},
                {{
                  "id": "bookmark-empty-ba",
                  "title": "Plain Bookmark Login",
                  "scope": {{"urls": ["https://bookmark.r22.example"]}},
                  "credentials": [{{"type": "basic-auth"}}]
                }},
                {{
                  "id": "multi-col-item",
                  "title": "Multi Collection Item",
                  "credentials": [{{"type": "basic-auth", "username": "mc", "password": "pw"}}]
                }},
                {{
                  "id": "pk-user-conflict",
                  "title": "Conflicting Passkey Username",
                  "credentials": [
                    {{
                      "type": "passkey",
                      "credentialId": "{pk_c_cid}",
                      "rpId": "user-conflict.r22.example",
                      "username": "alice",
                      "userName": "bob",
                      "userHandle": "YWxpY2U",
                      "key": "{pk_c_key}"
                    }}
                  ]
                }}
              ]
            }}
          ]
        }}"#,
        note_meta_id = note_meta_id,
        pk_note_cid = base64url_encode(&pk_note.credential_id),
        pk_note_key = base64url_encode(pk_note.private_key_pkcs8.as_der()),
        pk_c_cid = base64url_encode(&pk_conflict.credential_id),
        pk_c_key = base64url_encode(pk_conflict.private_key_pkcs8.as_der()),
    );
    let prev = reg
        .parse_for_provider("cxf", "r22.cxf", cxf.as_bytes())
        .unwrap();

    // F441: Explicit `keyfold.meta.note` + empty `basic-auth` stays `secureNote` and isolates passkey,
    // while untagged bookmark Login with empty `basic-auth` stays `login`!
    let note_it = prev
        .items
        .iter()
        .find(|i| i.title == "Explicit Note With Empty BasicAuth" && i.item_kind == "secureNote")
        .expect("Explicit Note with empty basic-auth MUST remain secureNote (`F441`)");
    assert!(note_it.passkeys.is_empty());
    assert!(!note_it.totp_secret.is_empty());
    assert!(
        prev.items
            .iter()
            .any(|i| i.item_kind == "login" && i.passkeys.iter().any(|p| p.rp_id == "note-iso.r22.example")),
        "Passkey on explicit Note with empty basic-auth MUST split into isolated Login (`F441`)"
    );
    let bm_it = prev
        .items
        .iter()
        .find(|i| i.title == "Plain Bookmark Login")
        .unwrap();
    assert_eq!(bm_it.item_kind, "login");

    // F447: Multi-collection membership MUST emit warning!
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("multiple_collection_membership")),
        "Multi-collection item MUST warn on dropped 2nd collection (`F447`): {:?}",
        prev.summary.warnings
    );

    // F448: Conflicting passkey `username` vs `userName` MUST reject & warn!
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("conflicting_passkey_username")),
        "Conflicting passkey username/userName MUST warn (`F448`): {:?}",
        prev.summary.warnings
    );
}

#[test]
fn cxf_r23_ws_basic_auth_translated_meta_id_dup_pk_user_outer_otp_plus_and_same_name_multi_col() {
    let reg = MigrationRegistry::default();
    let pk_dup = keyfold_crypto::create_passkey_credential("dup-user.r23.example", true).unwrap();
    let pk_dup_cid = base64url_encode(&pk_dup.credential_id);
    let pk_dup_key = base64url_encode(pk_dup.private_key_pkcs8.as_der());
    let note_meta_id = base64url_encode(b"keyfold.meta.note");
    let db_meta_id = base64url_encode(b"keyfold.meta.database");

    let cxf = format!(
        r#"{{
          "version": {{"major": 0, "minor": 1}},
          "exporterName": "R23Suite",
          "timestamp": 1765940000,
          "accounts": [
            {{
              "id": "acct-r23",
              "userName": "DefaultVault",
              "collections": [
                {{"id": "col-a", "title": "Work", "items": [{{"item": "same-name-multi"}}]}},
                {{"id": "col-b", "title": "Work", "items": [{{"item": "same-name-multi"}}]}}
              ],
              "items": [
                {{
                  "id": "note-ws-ba",
                  "title": "Note With Whitespace Username",
                  "scope": {{"urls": ["https://ws-note.r23.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": {{"value": "   "}}, "password": {{"value": ""}}}},
                    {{"type": "totp", "secret": "JBSWY3DPEHPK3PXP"}},
                    {{
                      "type": "custom-fields",
                      "id": "{note_meta_id}",
                      "label": "安全笔记",
                      "fields": [{{"id": "nf", "label": "noteFormat", "fieldType": "string", "value": "markdown"}}]
                    }}
                  ]
                }},
                {{
                  "id": "translated-db",
                  "title": "Translated DB Label",
                  "scope": {{"urls": ["https://db-admin.r23.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "dbroot", "password": "DbSecret!23"}},
                    {{
                      "type": "custom-fields",
                      "id": "{db_meta_id}",
                      "label": "数据库",
                      "fields": [
                        {{"id": "h", "label": "host", "fieldType": "string", "value": "db23.internal"}},
                        {{"id": "p", "label": "port", "fieldType": "string", "value": "5432"}}
                      ]
                    }}
                  ]
                }},
                {{
                  "id": "dup-pk-users",
                  "title": "Dup Passkey Usernames",
                  "credentials": [
                    {{"type": "passkey", "credentialId": "{pk_dup_cid}", "rpId": "dup-user.r23.example", "userName": "Alice", "userHandle": "YWxpY2U", "key": "{pk_dup_key}"}},
                    {{"type": "passkey", "credentialId": "{pk_dup_cid}", "rpId": "dup-user.r23.example", "userName": "Bob", "userHandle": "YWxpY2U", "key": "{pk_dup_key}"}}
                  ]
                }},
                {{
                  "id": "otp-outer-plus",
                  "title": "Outer OTP Plus Alias",
                  "scope": {{"urls": ["https://plus-otp.r23.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "alice+work@example.com", "password": "pw"}},
                    {{"type": "totp", "secret": "otpauth://totp/Acme:alice+work@example.com?secret=JBSWY3DPEHPK3PXP", "digits": 8}}
                  ]
                }},
                {{
                  "id": "same-name-multi",
                  "title": "Same Title Two Collections",
                  "credentials": [{{"type": "basic-auth", "username": "u", "password": "p"}}]
                }}
              ]
            }}
          ]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r23.cxf", cxf.as_bytes()).unwrap();

    // F456: Whitespace-only basic-auth username MUST NOT turn explicit `keyfold.meta.note` into Login!
    let note_it = prev
        .items
        .iter()
        .find(|i| i.title == "Note With Whitespace Username")
        .unwrap();
    assert_eq!(note_it.item_kind, "secureNote", "Whitespace username MUST NOT defeat Secure Note isolation (`F456`)");
    assert_eq!(note_it.dev_meta.note_format, "markdown", "Translated `keyfold.meta.note` label MUST still decode metadata (`F457`)");

    // F457: Translated label `"数据库"` with binary ID `keyfold.meta.database` MUST stay `database`!
    let db_it = prev
        .items
        .iter()
        .find(|i| i.title == "Translated DB Label")
        .unwrap();
    assert_eq!(db_it.item_kind, "database", "Explicit keyfold.meta.database ID with translated label MUST remain database (`F457`)");
    assert_eq!(db_it.dev_meta.host, "db23.internal");
    assert_eq!(db_it.dev_meta.port, "5432");

    // F459: Duplicate passkeys with conflicting non-empty usernames MUST warn!
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("duplicate_passkey_username_conflict")),
        "Duplicate passkey conflicting username MUST warn (`F459`): {:?}",
        prev.summary.warnings
    );

    // F460: Outer CXF TOTP params merged onto `otpauth://totp/Acme:alice+work@example.com?...` MUST keep `+`!
    let otp_it = prev
        .items
        .iter()
        .find(|i| i.title == "Outer OTP Plus Alias")
        .unwrap();
    let parsed_otp = keyfold_crypto::parse_otp_input(&otp_it.totp_secret).unwrap();
    assert_eq!(parsed_otp.account.as_deref(), Some("alice+work@example.com"));
    assert_eq!(parsed_otp.digits, 8);

    // F463: Two distinct collection IDs sharing display title `"Work"` MUST warn `multiple_collection_membership`!
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("multiple_collection_membership")),
        "Same-titled distinct collection IDs referencing one item MUST warn (`F463`): {:?}",
        prev.summary.warnings
    );
}

#[test]
fn cxf_r25_passkey_user_backfill_same_title_cols_url_basic_auth_db_ssh_host_and_ga_plus() {
    let reg = MigrationRegistry::default();
    let pk = keyfold_crypto::create_passkey_credential("r25-order.example", true).unwrap();
    let pk_cid = base64url_encode(&pk.credential_id);
    let pk_key = base64url_encode(pk.private_key_pkcs8.as_der());
    let db_meta_id = base64url_encode(b"keyfold.meta.database");
    let ssh_priv_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\ndb-ssh-r25\n-----END OPENSSH PRIVATE KEY-----";
    let ssh_priv_b64 = base64url_encode(ssh_priv_pem.as_bytes());

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765933000,
          "accounts": [
            {{
              "id": "acc-r25",
              "fullName": "DefaultVault",
              "collections": [
                {{"id": "col-p1", "title": "Personal", "items": [{{"item": "col-item-1"}}]}},
                {{"id": "col-p2", "title": "Personal", "items": [{{"item": "col-item-2"}}]}}
              ],
              "items": [
                {{
                  "id": "pk-empty-user",
                  "title": "Passkey Anonymous First",
                  "scope": {{"urls": ["https://r25-order.example"]}},
                  "credentials": [
                    {{"type": "passkey", "credentialId": "{pk_cid}", "rpId": "r25-order.example", "userHandle": "YTQ3Mg", "key": "{pk_key}"}}
                  ]
                }},
                {{
                  "id": "pk-named-user",
                  "title": "Passkey Named Second",
                  "scope": {{"urls": ["https://r25-order.example"]}},
                  "credentials": [
                    {{"type": "passkey", "credentialId": "{pk_cid}", "rpId": "r25-order.example", "userName": "alice472", "userHandle": "YTQ3Mg", "key": "{pk_key}"}}
                  ]
                }},
                {{
                  "id": "col-item-1",
                  "title": "Portal",
                  "scope": {{"urls": ["https://same-col.example"]}},
                  "credentials": [{{"type": "basic-auth", "username": "u1", "password": "p1"}}]
                }},
                {{
                  "id": "col-item-2",
                  "title": "Portal",
                  "scope": {{"urls": ["https://same-col.example"]}},
                  "credentials": [{{"type": "basic-auth", "username": "u2", "password": "p2"}}]
                }},
                {{
                  "id": "url-only-first-basic",
                  "title": "URL Placeholder First",
                  "credentials": [
                    {{"type": "basic-auth", "urls": ["https://r25-basic.example"]}},
                    {{"type": "basic-auth", "username": "realuser", "password": "RealPassword475!"}}
                  ]
                }},
                {{
                  "id": "db-with-ssh-and-url-host",
                  "title": "Prod DB With SSH",
                  "scope": {{"urls": ["https://db477.internal:5432", "https://replica477.internal"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "dbadmin", "password": "DbSecret476!"}},
                    {{"type": "ssh-key", "keyType": "ssh-ed25519", "privateKey": "{ssh_priv_b64}", "publicKey": "ssh-ed25519 AAAAC3r25"}},
                    {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                      {{"label": "databaseName", "fieldType": "string", "value": "orders"}}
                    ]}}
                  ]
                }}
              ]
            }}
          ]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r25.cxf", cxf.as_bytes()).unwrap();

    // B1: Cross-item CXF items convert independently (no cross-item passkey username backfill).
    let pk_first = prev.items.iter().find(|i| i.title == "Passkey Anonymous First").unwrap();
    assert_eq!(pk_first.passkeys[0].user_name, "");
    assert_eq!(pk_first.username, "");

    // F474: Two distinct collections titled `"Personal"` MUST produce distinct `source_vault` names!
    let c1 = prev.items.iter().find(|i| i.source_id == "col-item-1").unwrap();
    let c2 = prev.items.iter().find(|i| i.source_id == "col-item-2").unwrap();
    assert_ne!(
        c1.source_vault.to_ascii_lowercase(),
        c2.source_vault.to_ascii_lowercase(),
        "Distinct collections sharing display title MUST NOT collapse into one vault (`F474`): {:?} vs {:?}",
        c1.source_vault,
        c2.source_vault
    );

    // F475: URL-only basic-auth placeholder BEFORE real basic-auth MUST NOT demote real password!
    let url_first = prev.items.iter().find(|i| i.title == "URL Placeholder First").unwrap();
    assert_eq!(url_first.username, "realuser");
    assert_eq!(url_first.password, "RealPassword475!");
    assert_eq!(url_first.domains, vec!["r25-basic.example"]);

    // F476 + F477: Explicit Database with SSH key and URL-only host MUST stay `database`,
    // keep `domains` empty, backfill `dev_meta.host` + `port`, retain extra URL as custom field,
    // AND preserve the first SSH private key across import -> CXF export -> re-import!
    let db_it = prev.items.iter().find(|i| i.title == "Prod DB With SSH").unwrap();
    assert_eq!(db_it.item_kind, "database");
    assert!(db_it.domains.is_empty(), "Database MUST NEVER enter web AutoFill domains (`F477`)");
    assert_eq!(db_it.dev_meta.host, "db477.internal", "Database host MUST backfill from scope.urls (`F477`)");
    assert_eq!(db_it.dev_meta.port, "5432", "Database port MUST backfill from scope.urls (`F477`)");
    assert!(
        db_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "url" && f.value == "https://replica477.internal"),
        "Extra Database scope URL MUST be preserved as non-autofill URL field (`F477`)"
    );
    assert!(
        db_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == ssh_priv_pem),
        "Database first SSH private key MUST be preserved as protected field (`F476`)"
    );
    let exported_db = crate::providers::cxf::export_items_to_cxf_json(
        "Keyfold",
        std::slice::from_ref(db_it),
        1765933001,
    );
    let reimported_db = reg.parse_for_provider("cxf", "db-rt.cxf", exported_db.as_bytes()).unwrap();
    let db_rt = reimported_db.items.iter().find(|i| i.title == "Prod DB With SSH").unwrap();
    assert_eq!(db_rt.item_kind, "database");
    assert_eq!(db_rt.dev_meta.host, "db477.internal");
    assert_eq!(db_rt.dev_meta.port, "5432");
    assert!(
        db_rt.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == ssh_priv_pem),
        "Database SSH private key MUST survive CXF export -> re-import roundtrip (`F476`)"
    );

    // F478: `otpauth-migration://offline?data=...` with UNESCAPED literal `+` in standard Base64
    // MUST parse cleanly in BOTH `parse_otp_inputs_lossless` and `parse_otp_input`!
    // Build a protobuf payload whose standard Base64 contains `+` (bytes containing 0xfb -> `+` in std Base64).
    let raw_secret = [0xfb, 0xef, 0xbe, 0x00, 0xfb, 0xef, 0xbe, 0x00, 0xfb, 0xef];
    let mut entry = Vec::new();
    entry.push(0x0a);
    entry.push(raw_secret.len() as u8);
    entry.extend_from_slice(&raw_secret);
    entry.push(0x12);
    entry.push(5);
    entry.extend_from_slice(b"alice");
    entry.push(0x1a);
    entry.push(4);
    entry.extend_from_slice(b"Acme");
    entry.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, 0x02]);
    let mut payload = vec![0x0a, entry.len() as u8];
    payload.extend_from_slice(&entry);
    // Standard Base64 (replaces `-` -> `+`, `_` -> `/` from base64url)
    let std_b64 = base64url_encode(&payload).replace('-', "+").replace('_', "/");
    assert!(std_b64.contains('+'), "Test payload MUST contain literal `+` in standard Base64");
    let ga_uri = format!("otpauth-migration://offline?data={std_b64}");
    let parsed_all = keyfold_crypto::parse_otp_inputs_lossless(&ga_uri)
        .expect("Literal `+` in otpauth-migration data MUST NOT be dropped (`F478`)");
    assert_eq!(parsed_all.len(), 1);
    assert_eq!(parsed_all[0].issuer.as_deref(), Some("Acme"));
    let parsed_one = keyfold_crypto::parse_otp_input(&ga_uri)
        .expect("Single-entry parse_otp_input MUST also preserve literal `+` (`F478`)");
    assert_eq!(parsed_one.secret.as_str(), parsed_all[0].secret.as_str());
}

#[test]
fn cxf_r26_placeholder_scope_sub_pk_deterministic_unicode_vaults_ports_subtitle_and_apple_sha512() {
    let reg = MigrationRegistry::default();
    let pk_sub = keyfold_crypto::create_passkey_credential("login.r26-sub.example", true).unwrap();
    let pk_sub_cid = base64url_encode(&pk_sub.credential_id);
    let pk_sub_key = base64url_encode(pk_sub.private_key_pkcs8.as_der());
    let db_meta_id = base64url_encode(b"keyfold.meta.database");

    // (a) `F482` + `F484` + `F485` + `F486` + `F487` + `F488` + `F490`
    let build_cxf = |reverse_cols: bool| -> String {
        let cols_json = if reverse_cols {
            r#"[{"id": "col-z", "title": "работа", "subtitle": "Lower Note", "items": [{"item": "i-col-z"}]},
                {"id": "col-a", "title": "Работа", "subtitle": "Upper Note", "items": [{"item": "i-col-a"}]}]"#
        } else {
            r#"[{"id": "col-a", "title": "Работа", "subtitle": "Upper Note", "items": [{"item": "i-col-a"}]},
                {"id": "col-z", "title": "работа", "subtitle": "Lower Note", "items": [{"item": "i-col-z"}]}]"#
        };
        format!(
            r#"{{
              "version": {{"major": 1, "minor": 0}},
              "exporterRpId": "com.test",
              "exporterDisplayName": "Test",
              "timestamp": 1765934000,
              "accounts": [
                {{
                  "id": "acc-1",
                  "fullName": "SharedName",
                  "collections": {cols_json},
                  "items": [
                    {{"id": "i-col-a", "title": "Item A", "credentials": [{{"type": "basic-auth", "username": "ua", "password": "pa"}}]}},
                    {{"id": "i-col-z", "title": "Item Z", "credentials": [{{"type": "basic-auth", "username": "uz", "password": "pz"}}]}},
                    {{"id": "i-uncol-1", "title": "Uncol 1", "credentials": [{{"type": "basic-auth", "username": "u1", "password": "p1"}}]}},
                    {{
                      "id": "i-placeholder-b",
                      "title": "Placeholder Must Not Widen B",
                      "credentials": [
                        {{"type": "basic-auth", "urls": ["https://a-placeholder.example"]}},
                        {{"type": "basic-auth", "username": "alice482", "password": "PwB482!", "urls": ["https://b-real.example"]}}
                      ]
                    }},
                    {{
                      "id": "i-sub-pk",
                      "title": "Subdomain Passkey Kept Attached",
                      "scope": {{"urls": ["https://r26-sub.example"]}},
                      "credentials": [
                        {{"type": "basic-auth", "username": "alice484"}},
                        {{"type": "passkey", "credentialId": "{pk_sub_cid}", "rpId": "login.r26-sub.example", "userName": "alice484", "userHandle": "YTQ4NA", "key": "{pk_sub_key}"}}
                      ]
                    }},
                    {{
                      "id": "i-db-ports",
                      "title": "DB Multi Port",
                      "scope": {{"urls": ["https://db488.internal:5432", "https://db488.internal:6432"]}},
                      "credentials": [
                        {{"type": "basic-auth", "username": "dbu", "password": "dbp"}},
                        {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                          {{"label": "databaseName", "fieldType": "string", "value": "main"}}
                        ]}}
                      ]
                    }}
                  ]
                }},
                {{
                  "id": "acc-2",
                  "fullName": "SharedName",
                  "collections": [],
                  "items": [
                    {{"id": "i-uncol-2", "title": "Uncol 2", "credentials": [{{"type": "basic-auth", "username": "u2", "password": "p2"}}]}}
                  ]
                }}
              ]
            }}"#
        )
    };
    let prev_fwd = reg.parse_for_provider("cxf", "r26-fwd.cxf", build_cxf(false).as_bytes()).unwrap();
    let prev_rev = reg.parse_for_provider("cxf", "r26-rev.cxf", build_cxf(true).as_bytes()).unwrap();

    // F482: Real `b-real.example` password MUST NOT widen onto `a-placeholder.example`!
    let ph_it = prev_fwd.items.iter().find(|i| i.title == "Placeholder Must Not Widen B").unwrap();
    assert_eq!(ph_it.domains, vec!["b-real.example"], "Placeholder URL MUST NOT widen real credential (`F482`)");
    assert_eq!(ph_it.password, "PwB482!");
    assert!(ph_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "url" && f.value == "https://a-placeholder.example"));

    // F484: `login.r26-sub.example` passkey on `r26-sub.example` item MUST stay attached (not split)!
    let sub_items: Vec<_> = prev_fwd.items.iter().filter(|i| i.username == "alice484").collect();
    assert_eq!(sub_items.len(), 1, "Subdomain passkey MUST remain attached to parent-domain Login (`F484`)");
    assert_eq!(sub_items[0].passkeys.len(), 1);
    assert_eq!(sub_items[0].domains, vec!["r26-sub.example"]);

    // F485 + F487 + F490: Unicode case-colliding `Работа` vs `работа` MUST disambiguate
    // deterministically regardless of array order, and preserve collection subtitles!
    let va_fwd = &prev_fwd.items.iter().find(|i| i.source_id == "i-col-a").unwrap().source_vault;
    let vz_fwd = &prev_fwd.items.iter().find(|i| i.source_id == "i-col-z").unwrap().source_vault;
    let va_rev = &prev_rev.items.iter().find(|i| i.source_id == "i-col-a").unwrap().source_vault;
    let vz_rev = &prev_rev.items.iter().find(|i| i.source_id == "i-col-z").unwrap().source_vault;
    assert_ne!(va_fwd.to_lowercase(), vz_fwd.to_lowercase(), "Unicode-equal collection names MUST disambiguate (`F487`)");
    assert_eq!(va_fwd, va_rev, "Disambiguated vault name MUST be stable across collection array reorder (`F485`)");
    assert_eq!(vz_fwd, vz_rev);
    assert_eq!(prev_fwd.summary.vault_notes.get(va_fwd).map(String::as_str), Some("Upper Note"), "Collection subtitle MUST be preserved (`F490`)");
    assert_eq!(prev_fwd.summary.vault_notes.get(vz_fwd).map(String::as_str), Some("Lower Note"));

    // F486: Two distinct accounts sharing `fullName = "SharedName"` with uncollected items MUST disambiguate!
    let u1_vault = &prev_fwd.items.iter().find(|i| i.source_id == "i-uncol-1").unwrap().source_vault;
    let u2_vault = &prev_fwd.items.iter().find(|i| i.source_id == "i-uncol-2").unwrap().source_vault;
    assert_ne!(u1_vault.to_lowercase(), u2_vault.to_lowercase(), "Distinct accounts sharing fullName MUST disambiguate (`F486`)");

    // F488: Same-host different-port URLs on Database MUST preserve BOTH ports!
    let db_it = prev_fwd.items.iter().find(|i| i.title == "DB Multi Port").unwrap();
    assert_eq!(db_it.dev_meta.host, "db488.internal");
    assert_eq!(db_it.dev_meta.port, "5432");
    assert!(
        db_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "url" && f.value == "https://db488.internal:6432"),
        "Same-host second port MUST be preserved in non-autofill URL field (`F488`)"
    );

    // F493: Apple CSV with valid SHA512 `otpauth://totp/...` URI MUST preserve raw URI in protected field + warn!
    let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\nSHA512Site,https://sha512.example,alice,pw,note,\"otpauth://totp/SHA512Site:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=6&period=30\"\n";
    let apple_prev = reg.parse_for_provider("apple_passwords", "apple.csv", apple_csv.as_bytes()).unwrap();
    let sha512_row = apple_prev.items.iter().find(|i| i.title == "SHA512Site").unwrap();
    assert!(sha512_row.totp_secret.is_empty());
    assert!(
        sha512_row.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("algorithm=SHA512")),
        "Apple CSV uncomputable valid otpauth:// URI MUST be preserved as protected field (`F493`)"
    );
    assert!(apple_prev.summary.warnings.iter().any(|w| w.contains("invalid_totp")));
}

#[test]
fn cxf_r27_joint_placeholder_split_pk_nfc_empty_col_export_notes_host_query_dup_disp_and_subtitle() {
    let reg = MigrationRegistry::default();
    let pk_b = keyfold_crypto::create_passkey_credential("b-r27-split.example", true).unwrap();
    let pk_b_cid = crate::base64url_encode(&pk_b.credential_id);
    let pk_b_key = crate::base64url_encode(pk_b.private_key_pkcs8.as_der());

    let pk_dup = keyfold_crypto::create_passkey_credential("dup-disp-r27.example", true).unwrap();
    let pk_dup_cid = crate::base64url_encode(&pk_dup.credential_id);
    let pk_dup_key = crate::base64url_encode(pk_dup.private_key_pkcs8.as_der());

    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "exporterRpId": "com.test",
          "exporterDisplayName": "Test",
          "timestamp": 1765940000,
          "accounts": [{{
            "id": "acc-r27",
            "collections": [
              {{"id": "col-a-empty", "title": "Personal", "subtitle": "Empty Note", "items": []}},
              {{"id": "col-b-live", "title": "Personal", "subtitle": "Live B Note", "items": [{{"item": "i-live-b"}}]}},
              {{"id": "col-nfc", "title": "Caf\u00e9", "items": [{{"item": "i-nfc"}}]}},
              {{"id": "col-nfd", "title": "Cafe\u0301", "items": [{{"item": "i-nfd"}}]}}
            ],
            "items": [
              {{
                "id": "i-joint-ph",
                "title": "Joint Scope Placeholder",
                "subtitle": "Prod Environment",
                "scope": {{"urls": ["https://a-ph27.example", "https://b-real27.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a-ph27.example"]}},
                  {{"type": "basic-auth", "username": "alice27", "password": "PwB27!", "urls": ["https://b-real27.example"]}}
                ]
              }},
              {{
                "id": "i-split-pk",
                "title": "Split Passkey Source",
                "scope": {{"urls": ["https://a-r27-split.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice_split27", "password": "", "urls": ["https://a-r27-split.example"]}},
                  {{"type": "passkey", "credentialId": "{pk_b_cid}", "rpId": "b-r27-split.example", "username": "alice_split27", "userHandle": "YXM", "key": "{pk_b_key}"}}
                ]
              }},
              {{
                "id": "i-live-b",
                "title": "Live B Item",
                "scope": {{"urls": ["https://live-b27.example"]}},
                "credentials": [{{"type": "basic-auth", "username": "u", "password": "p"}}]
              }},
              {{
                "id": "i-nfc",
                "title": "NFC Cafe Item",
                "scope": {{"urls": ["https://nfc27.example"]}},
                "credentials": [{{"type": "basic-auth", "username": "u1", "password": "p1"}}]
              }},
              {{
                "id": "i-nfd",
                "title": "NFD Cafe Item",
                "scope": {{"urls": ["https://nfd27.example"]}},
                "credentials": [{{"type": "basic-auth", "username": "u2", "password": "p2"}}]
              }},
              {{
                "id": "i-db-query",
                "title": "DB Query URL",
                "scope": {{"urls": ["db27.example:5432/connect?next=https://other27.example"]}},
                "credentials": [
                  {{"type": "custom-fields", "id": "a2V5Zm9sZC5tZXRhLmRhdGFiYXNl", "label": "Keyfold Database", "fields": [{{"id": "dbEngine", "fieldType": "string", "value": "PostgreSQL"}}]}},
                  {{"type": "basic-auth", "username": "pg27", "password": "DbPw27!"}}
                ]
              }},
              {{
                "id": "i-dup-disp",
                "title": "Dup Display Passkey",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{pk_dup_cid}", "rpId": "dup-disp-r27.example", "userDisplayName": "Alice Label", "userHandle": "ZGQ", "key": "{pk_dup_key}"}},
                  {{"type": "passkey", "credentialId": "{pk_dup_cid}", "rpId": "dup-disp-r27.example", "userDisplayName": "Bob Label", "userHandle": "ZGQ", "key": "{pk_dup_key}"}}
                ]
              }}
            ]
          }}]
        }}"#
    );

    let prev = reg.parse_for_provider("cxf", "r27.cxf", cxf.as_bytes()).unwrap();

    // 1. Joint scope stays intact on primary item (`B2`) + subtitle preserved!
    let ph_it = prev.items.iter().find(|i| i.title == "Joint Scope Placeholder").unwrap();
    assert_eq!(ph_it.domains, vec!["a-ph27.example", "b-real27.example"]);
    assert!(ph_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Subtitle" && f.value == "Prod Environment"));
    assert!(!prev.summary.warnings.iter().any(|w| w.contains("Joint Scope Placeholder") && w.contains("unassigned_url_scope")));

    // 2. Split-RP passkey item marks primary DTO with `source_had_passkeys == true`!
    let split_primary = prev.items.iter().find(|i| i.source_id == "i-split-pk").unwrap();
    assert!(split_primary.passkeys.is_empty());
    assert!(split_primary.source_had_passkeys, "Primary DTO MUST retain source_had_passkeys across RP split (`R27`)");

    // 3. Empty collection A reserves `"Personal"` so B stays `"Personal (2)"` (and empty A emits no note)!
    let live_b = prev.items.iter().find(|i| i.source_id == "i-live-b").unwrap();
    assert_eq!(live_b.source_vault, "Personal (2)");
    assert_eq!(prev.summary.vault_notes.get("Personal (2)").map(String::as_str), Some("Live B Note"));
    assert!(!prev.summary.vault_notes.contains_key("Personal"));

    // 4. NFC vs NFD colliding collection titles MUST disambiguate!
    let nfc_v = &prev.items.iter().find(|i| i.source_id == "i-nfc").unwrap().source_vault;
    let nfd_v = &prev.items.iter().find(|i| i.source_id == "i-nfd").unwrap().source_vault;
    assert_ne!(
        keyfold_crypto::normalize_nfc_lowercase(nfc_v),
        keyfold_crypto::normalize_nfc_lowercase(nfd_v),
        "NFC and NFD canonically-equivalent vault titles MUST disambiguate (`R27`)"
    );

    // 5. Server/Database host extraction MUST NOT treat `https://` inside query string as scheme!
    let db_q = prev.items.iter().find(|i| i.title == "DB Query URL").unwrap();
    assert_eq!(db_q.dev_meta.host, "db27.example");
    assert_eq!(db_q.dev_meta.port, "5432");

    // 6. Conflicting sole `userDisplayName` on same-item duplicate passkeys MUST emit warning!
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("duplicate_passkey_display_name_conflict")),
        "Conflicting sole display names on duplicate passkeys MUST emit warning (`R27`)"
    );

    // 7. Standard `.cxf` export request with `vaultNotes` roundtrips `collection.subtitle`!
    let export_req = r#"{"accountName":"Keyfold","timestampSecs":1765940001,"vaultNotes":{"Finance":"Vault Note RT"},"items":[{"sourceId":"rt-1","sourceVault":"Finance","itemKind":"login","title":"Bank","domains":["bank27.example"],"username":"alice","password":"Pw!"}]}"#;
    let exported = crate::providers::cxf::export_request_json_to_cxf(export_req.as_bytes()).unwrap();
    let rt_prev = reg.parse_for_provider("cxf", "rt.cxf", exported.as_bytes()).unwrap();
    assert_eq!(rt_prev.summary.vault_notes.get("Finance").map(String::as_str), Some("Vault Note RT"));
}

#[test]
fn round28_structural_migration_and_verified_shred_regressions() {
    let reg = MigrationRegistry::default();
    let p256 = keyfold_crypto::create_passkey_credential("b28.example", true).unwrap();
    let pk_b64 = crate::base64url_encode(p256.private_key_pkcs8.as_der());
    // Valid Ed25519 PKCS#8 (unsupported by Keyfold's P-256 passkey validator) for `F516`.
    let fake_ed25519_b64 = crate::base64url_encode(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        0x04, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21,
        22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    ]);

    let cxf = format!(
        r#"{{
  "version": {{ "major": 1, "minor": 0 }},
  "accounts": [{{
    "id": "acc28",
    "username": "alice",
    "collections": [
      {{ "id": "col-untitled", "title": "   ", "subtitle": "Untitled Vault Note", "items": [{{ "item": "item-untitled" }}] }},
      {{ "id": "col-dup", "title": "FirstCol", "subtitle": "First Note", "items": [{{ "item": "item-dup-1" }}] }},
      {{ "id": "col-dup", "title": "SecondCol", "subtitle": "Second Note", "items": [{{ "item": "item-dup-2" }}] }}
    ],
    "items": [
      {{
        "id": "item-f515",
        "title": "DualDomainItem",
        "credentials": [
          {{ "type": "basic-auth", "urls": ["https://a28.example"], "username": "alice", "password": "PwA" }},
          {{ "type": "basic-auth", "urls": ["https://b28.example"], "username": "alice" }},
          {{ "type": "passkey", "credentialId": "Y3JlZC01MTU", "rpId": "b28.example", "username": "alice", "userHandle": "dWgtNTE1", "key": "{pk_b64}" }}
        ]
      }},
      {{
        "id": "item-f516",
        "title": "UnsupportedEd25519",
        "credentials": [
          {{ "type": "basic-auth", "urls": ["https://ed28.example"], "username": "alice" }},
          {{ "type": "passkey", "credentialId": "Y3JlZC01MTY", "rpId": "ed28.example", "username": "alice", "userHandle": "dWgtNTE2", "key": "{fake_ed25519_b64}" }}
        ]
      }},
      {{
        "id": "item-untitled",
        "title": "UntitledMember",
        "credentials": [
          {{ "type": "basic-auth", "urls": ["https://untitled28.example"], "username": "u", "password": "p" }}
        ]
      }},
      {{
        "id": "item-dup-1",
        "title": "Dup1",
        "credentials": [{{ "type": "basic-auth", "urls": ["https://dup1.example"], "username": "u1", "password": "p1" }}]
      }},
      {{
        "id": "item-dup-2",
        "title": "Dup2",
        "credentials": [{{ "type": "basic-auth", "urls": ["https://dup2.example"], "username": "u2", "password": "p2" }}]
      }},
      {{
        "id": "item-f522",
        "title": "MultiPasskeySub",
        "subtitle": "Corporate SSO Subtitle",
        "credentials": [
          {{ "type": "passkey", "credentialId": "Y3JlZC01MjItMQ", "rpId": "corp28.example", "username": "alice", "userHandle": "dWgtNTIyLTE", "key": "{pk_b64}" }},
          {{ "type": "passkey", "credentialId": "Y3JlZC01MjItMg", "rpId": "corp28.example", "username": "bob", "userHandle": "dWgtNTIyLTI", "key": "{pk_b64}" }}
        ]
      }},
      {{
        "id": "item-f526",
        "title": "BlankAliasUser",
        "credentials": [
          {{ "type": "basic-auth", "urls": ["https://alias28.example"], "username": "   ", "userName": "alice", "password": "Pw!" }}
        ]
      }}
    ]
  }}]
}}"#
    );

    let prev = reg
        .parse_for_provider("cxf", "r28.cxf", cxf.as_bytes())
        .unwrap();

    // B2: `item-f515` keeps primary login on `a28.example` (`source_had_passkeys == true`),
    // retains secondary basic-auth as protected fields, and splits the `b28.example` passkey!
    let f515_primary = prev
        .items
        .iter()
        .find(|i| i.source_id == "item-f515")
        .expect("primary login for a28.example");
    assert_eq!(f515_primary.domains, vec!["a28.example".to_string()]);
    assert!(f515_primary.source_had_passkeys);
    let b28_pk = prev
        .items
        .iter()
        .find(|i| i.source_id == "item-f515:b28.example:alice")
        .expect("isolated passkey login for b28.example");
    assert_eq!(b28_pk.domains, vec!["b28.example".to_string()]);
    assert_eq!(b28_pk.passkeys.len(), 1);

    // F516: login with unsupported Ed25519 passkey MUST still mark `source_had_passkeys == true`
    let ed_item = prev
        .items
        .iter()
        .find(|i| i.source_id == "item-f516")
        .expect("F516 login item");
    assert!(ed_item.passkeys.is_empty());
    assert!(
        ed_item.source_had_passkeys,
        "rejected Ed25519 passkey must still set `source_had_passkeys = true` (`F516`)"
    );
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("invalid_passkey_skipped:UnsupportedEd25519")),
        "invalid Ed25519 passkey must still warn"
    );

    // F520: untitled top-level collection with subtitle & linked item gets `"Untitled"` + note
    let untitled_item = prev
        .items
        .iter()
        .find(|i| i.source_id == "item-untitled")
        .expect("untitled collection member");
    assert_eq!(untitled_item.source_vault, "Untitled");
    assert_eq!(
        prev.summary.vault_notes.get("Untitled").map(String::as_str),
        Some("Untitled Vault Note")
    );

    // F521: duplicate collection ID with conflicting title/subtitle emits shred-blocking warning
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("duplicate_collection_id_conflict")),
        "duplicate collection ID conflict MUST warn (`F521`): {:?}",
        prev.summary.warnings
    );

    // F522: multi-account pure-passkey item with non-redundant subtitle preserves primary + Subtitle
    let f522_primary = prev
        .items
        .iter()
        .find(|i| i.source_id == "item-f522")
        .expect("F522 primary item must be emitted to preserve Subtitle");
    assert!(
        f522_primary
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.label == "Subtitle" && f.value == "Corporate SSO Subtitle"),
        "non-redundant subtitle must be preserved on multi-account passkey item (`F522`)"
    );
    assert!(
        prev.items
            .iter()
            .any(|i| i.source_id.starts_with("item-f522:corp28.example:bob")),
        "second passkey account must still be split cleanly"
    );

    // F526: blank `username` alias skipped in favor of non-blank `userName` `"alice"`
    let f526_item = prev
        .items
        .iter()
        .find(|i| i.source_id == "item-f526")
        .expect("F526 item");
    assert_eq!(f526_item.username, "alice");
    assert_eq!(f526_item.password, "Pw!");

    // F525: Apple CSV row containing ONLY a whitespace-only password MUST NOT be silently dropped
    let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\n,,,\"  \",,\nGitHub,https://github.com,octo,Sec123,,\n";
    let csv_prev = reg
        .parse_for_provider("apple_passwords", "apple.csv", apple_csv.as_bytes())
        .unwrap();
    assert_eq!(csv_prev.items.len(), 2, "whitespace-only password row must be preserved (`F525`)");
    assert_eq!(csv_prev.items[0].password, "  ");
    assert_eq!(csv_prev.summary.skipped_count, 0);

    // F523: Standard `.cxf` export groups by stable vault ID so two same-named vaults stay separate
    let export_req = r#"{
      "accountName": "Keyfold",
      "timestampSecs": 1765940028,
      "vaults": [
        { "id": "vault-a", "name": "Work", "notes": "Alpha Note" },
        { "id": "vault-b", "name": "Work", "notes": "" }
      ],
      "vaultNotes": { "Work": "Alpha Note" },
      "items": [
        { "sourceId": "it-a", "sourceVaultId": "vault-a", "sourceVault": "Work", "itemKind": "login", "title": "A", "domains": ["a.example"], "username": "u", "password": "p" },
        { "sourceId": "it-b", "sourceVaultId": "vault-b", "sourceVault": "Work", "itemKind": "login", "title": "B", "domains": ["b.example"], "username": "u", "password": "p" }
      ]
    }"#;
    let exported = crate::providers::cxf::export_request_json_to_cxf(export_req.as_bytes()).unwrap();
    let rt_prev = reg
        .parse_for_provider("cxf", "same_name.cxf", exported.as_bytes())
        .unwrap();
    let it_a = rt_prev.items.iter().find(|i| i.title == "A").unwrap();
    let it_b = rt_prev.items.iter().find(|i| i.title == "B").unwrap();
    assert_ne!(
        it_a.source_vault, it_b.source_vault,
        "two same-named vaults with distinct IDs must export as distinct collections (`F523`)"
    );
    assert_eq!(
        rt_prev.summary.vault_notes.get(&it_a.source_vault).map(String::as_str),
        Some("Alpha Note")
    );
    assert!(
        !rt_prev.summary.vault_notes.contains_key(&it_b.source_vault),
        "empty-note same-named sibling vault must NOT inherit legacy note (`F523`)"
    );

    // F524: `secure_shred_verified_export_file` refuses modified content without wiping, and shreds exact match
    let tmp_dir = std::env::temp_dir().join(format!("keyfold-r28-shred-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let target = tmp_dir.join("export.cxf");
    let orig = b"{\"original\":true}";
    let expected_hash = keyfold_crypto::sha256_bytes(orig);
    std::fs::write(&target, b"{\"replaced\":true}").unwrap();
    let err = shred_verified_for_core_test(&target, Some(&expected_hash), None, 1024 * 1024)
        .expect_err("mismatched file MUST be refused (`F524`)");
    assert!(
        err.to_string().contains("source_file_modified_since_preview"),
        "unexpected error: {err}"
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"{\"replaced\":true}",
        "refused shred MUST leave replacement bytes completely intact"
    );

    std::fs::write(&target, orig).unwrap();
    shred_verified_for_core_test(&target, Some(&expected_hash), None, 1024 * 1024)
        .expect("matching file must be verified & shredded atomically");
    assert!(!target.exists(), "verified export file must be removed after shred");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn round29_vendor_passkey_malformed_col_multi_otp_and_locked_shred() {
    let reg = MigrationRegistry::default();

    // F532 + F536:
    // - Unrecognized `vendor-fido-cred` passkey payload MUST set `source_had_passkeys == true`
    // - Numeric/unparseable collection item `{"item": 123}` and non-array `items` MUST emit warnings
    let cxf = r#"{
  "version": { "major": 1, "minor": 0 },
  "accounts": [{
    "id": "acc29",
    "collections": [
      { "id": "col-bad-member", "title": "BadMemberVault", "subtitle": "MustNotLose", "items": [{ "item": 123 }] },
      { "id": "col-bad-array", "title": "BadArrayVault", "items": "not-an-array" }
    ],
    "items": [
      {
        "id": "123",
        "title": "NumericLinkTarget",
        "credentials": [
          { "type": "basic-auth", "urls": ["https://num29.example"], "username": "u", "password": "p" }
        ]
      },
      {
        "id": "vendor-pk-29",
        "title": "VendorFidoLogin",
        "credentials": [
          { "type": "basic-auth", "urls": ["https://vendor29.example"], "username": "alice" },
          { "type": "vendor-fido-cred", "rpId": "vendor29.example", "credentialId": "Y3JlZDI5", "key": "c2VjcmV0" }
        ]
      }
    ]
  }]
}"#;
    let prev = reg
        .parse_for_provider("cxf", "r29.cxf", cxf.as_bytes())
        .unwrap();
    let vendor_item = prev
        .items
        .iter()
        .find(|i| i.source_id == "vendor-pk-29")
        .expect("vendor fido login");
    assert!(
        vendor_item.source_had_passkeys,
        "unrecognized vendor passkey payload MUST still mark source_had_passkeys (`F532`)"
    );
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("malformed_collection_item")),
        "unparseable collection item must emit warning (`F536`): {:?}",
        prev.summary.warnings
    );
    assert!(
        prev.summary
            .warnings
            .iter()
            .any(|w| w.contains("malformed_collection_items")),
        "non-array collection items must emit warning (`F536`): {:?}",
        prev.summary.warnings
    );

    // F537: Multi-line Apple CSV OTPAuth cell MUST NOT silently drop the second URI!
    // (a) Two valid TOTP URIs -> BOTH preserved!
    let two_valid_csv = "Title,URL,Username,Password,Notes,OTPAuth\nDualOtp,https://dual29.example,alice,pw,,\"otpauth://totp/Dual:a?secret=JBSWY3DPEHPK3PXP&issuer=A\notpauth://totp/Dual:b?secret=KRUGS4ZANFZSAYJA&issuer=B\"\n";
    let dual_prev = reg
        .parse_for_provider("apple_passwords", "dual.csv", two_valid_csv.as_bytes())
        .unwrap();
    let dual_item = &dual_prev.items[0];
    let otp_fields: Vec<&str> = dual_item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(otp_fields.len(), 2, "Both valid newline-separated OTP URIs must be preserved (`F537`)");
    assert!(otp_fields[0].contains("JBSWY3DPEHPK3PXP"));
    assert!(otp_fields[1].contains("KRUGS4ZANFZSAYJA"));
    assert!(dual_prev.summary.warnings.is_empty());

    // (b) Second URI unsupported (SHA512) -> entire raw cell preserved in protected field + warning!
    let partial_bad_csv = "Title,URL,Username,Password,Notes,OTPAuth\nBadDualOtp,https://dualbad29.example,alice,pw,,\"otpauth://totp/Dual:a?secret=JBSWY3DPEHPK3PXP&issuer=A\notpauth://totp/Dual:b?secret=KRUGS4ZANFZSAYJA&algorithm=SHA512\"\n";
    let bad_dual_prev = reg
        .parse_for_provider("apple_passwords", "bad_dual.csv", partial_bad_csv.as_bytes())
        .unwrap();
    assert!(
        bad_dual_prev
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("invalid_totp")),
        "multi-URI cell with unsupported second URI MUST warn to block shred (`F537`)"
    );
    let protected_raw = bad_dual_prev.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .find(|f| f.field_type == "password" && f.label == "TOTP")
        .expect("raw multi-URI OTP must be preserved in protected field");
    assert!(protected_raw.value.contains("KRUGS4ZANFZSAYJA"));

    // F540: Locked file on Unix MUST refuse shred without wiping bytes
    #[cfg(unix)]
    {
        let tmp_dir = std::env::temp_dir().join(format!("keyfold-r29-lock-{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let locked_path = tmp_dir.join("locked.cxf");
        let payload = b"{\"locked29\":true}";
        std::fs::write(&locked_path, payload).unwrap();
        let digest = keyfold_crypto::sha256_bytes(payload);
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&locked_path)
            .unwrap();
        holder.try_lock().unwrap();
        let err = crate::secure_shred_verified_export_file(&locked_path, Some(&digest), 1024 * 1024)
            .expect_err("externally locked export file MUST NOT be shredded (`F540`)");
        assert!(err.to_string().contains("source_file_busy_or_locked"), "err={err}");
        assert_eq!(std::fs::read(&locked_path).unwrap(), payload);
        drop(holder);
        crate::secure_shred_verified_export_file(&locked_path, Some(&digest), 1024 * 1024)
            .expect("unlocked matching file must shred cleanly");
        assert!(!locked_path.exists());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

#[test]
fn round30_cxf_rp_alias_malformed_wrap_placeholder_scope_multi_outer_totp_and_col_meta() {
    let reg = MigrationRegistry::default();
    let cxf = r#"{
  "version": { "major": 1, "minor": 0 },
  "accounts": [{
    "id": "acc30",
    "collections": [
      { "id": "c-bad-sub", "title": "BadSubVault", "subtitle": { "value": "important" }, "items": [{ "item": "it-sub" }] },
      { "id": "c-bad-acct", "title": "BadAcctVault", "items": [{ "account": 123, "item": "it-sub" }] }
    ],
    "items": [
      {
        "id": "it-sub",
        "title": "SubTarget",
        "credentials": [
          { "type": "basic-auth", "urls": ["https://sub30.example"], "username": "u", "password": "p" }
        ]
      },
      {
        "id": "it-f548",
        "title": "CompatRpPrivateKey",
        "credentials": [
          { "type": "basic-auth", "urls": ["https://f548.example"], "username": "alice" },
          { "type": "public-key", "relyingPartyIdentifier": "f548.example", "id": "Y3JlZDMw", "userId": "dWgzMA", "key": "SECRET_PKCS8_MUST_NOT_LEAK" }
        ]
      },
      {
        "id": "it-f549",
        "title": "MalformedSwiftPasskey",
        "credentials": [
          { "type": "basic-auth", "urls": ["https://f549.example"], "username": "alice" },
          { "passkey": { "_0": null } }
        ]
      },
      {
        "id": "it-f550",
        "title": "ItemScopeWithPlaceholder",
        "scope": { "urls": ["https://b30.example"] },
        "credentials": [
          { "type": "basic-auth", "urls": ["https://a30.example"] },
          { "type": "basic-auth", "username": "alice", "password": "SecretB30!" }
        ]
      },
      {
        "id": "it-f551",
        "title": "OuterMultiTotp",
        "credentials": [
          { "type": "basic-auth", "urls": ["https://totp30.example"], "username": "alice", "password": "Pw!" },
          {
            "type": "totp",
            "digits": 6,
            "secret": "otpauth://totp/Site:a?secret=JBSWY3DPEHPK3PXP&issuer=A\notpauth://totp/Site:b?secret=KRUGS4ZANFZSAYJA&issuer=B"
          }
        ]
      }
    ]
  }]
}"#;

    let prev = reg
        .parse_for_provider("cxf", "r30.cxf", cxf.as_bytes())
        .unwrap();

    // F548: `relyingPartyIdentifier` + `key` MUST NOT degrade into custom fields / UI previews AND sets `source_had_passkeys`
    let f548 = prev.items.iter().find(|i| i.source_id == "it-f548").unwrap();
    assert!(f548.source_had_passkeys, "F548 must set source_had_passkeys");
    let serialized = prev.to_json_string();
    assert!(
        !serialized.contains("SECRET_PKCS8_MUST_NOT_LEAK"),
        "Private key in unknown relyingPartyIdentifier cred MUST NEVER leak into preview JSON (`F548`)"
    );

    // F549: Malformed Swift wrapper `{"passkey":{"_0":null}}` MUST still mark `source_had_passkeys == true`
    let f549 = prev.items.iter().find(|i| i.source_id == "it-f549").unwrap();
    assert!(f549.source_had_passkeys, "Malformed passkey wrapper must preserve source_had_passkeys (`F549`)");

    // F550: Placeholder URL `a30.example` MUST NOT widen autofill domains of item-scoped `b30.example`!
    let f550 = prev.items.iter().find(|i| i.source_id == "it-f550").unwrap();
    assert_eq!(f550.domains, vec!["b30.example".to_string()], "F550 must not widen autofill scope onto placeholder URL");
    assert!(
        f550.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "url" && f.value == "https://a30.example"),
        "Placeholder URL must still be preserved as non-autofill URL field (`F550`)"
    );

    // F551: Multi-line `totp` with outer `digits: 6` MUST preserve BOTH OTP seeds (not swallow #2 into #1)!
    let f551 = prev.items.iter().find(|i| i.source_id == "it-f551").unwrap();
    let f551_otps: Vec<&str> = f551
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(f551_otps.len(), 2, "Both outer-merged OTP URIs must be preserved (`F551`): {f551_otps:?}");
    assert!(f551_otps[0].contains("JBSWY3DPEHPK3PXP") && f551_otps[0].contains("issuer=A"));
    assert!(f551_otps[1].contains("KRUGS4ZANFZSAYJA") && f551_otps[1].contains("issuer=B"));

    // F553 & F554: Unparseable collection `subtitle` object AND malformed `account: 123` MUST warn!
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("malformed_collection_subtitle")),
        "Non-string collection subtitle must warn (`F553`): {:?}",
        prev.summary.warnings
    );
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("malformed_collection_item")),
        "Malformed explicit account ref must warn and NOT attach to current account (`F554`): {:?}",
        prev.summary.warnings
    );
    let sub_target = prev.items.iter().find(|i| i.source_id == "it-sub").unwrap();
    assert_eq!(sub_target.source_vault, "BadSubVault", "Malformed account ref must not overwrite valid vault membership");
}

#[test]
fn round31_passkey_leak_guard_totp_lossless_b64_padding_and_cxf_id_conflicts() {
    let reg = MigrationRegistry::default();

    // F567: `base64url_decode_flexible` MUST reject interior `=` padding (`AQ==Ag==`) & bad padded length!
    assert_eq!(base64url_decode_flexible("AQ=="), Some(vec![1]));
    assert_eq!(base64url_decode_flexible("AQ"), Some(vec![1]));
    assert_eq!(base64url_decode_flexible("AQ==Ag=="), None, "Interior padding must be rejected (`F567`)");
    assert_eq!(base64url_decode_flexible("AQ==="), None, "Excess trailing padding must be rejected (`F567`)");
    assert_eq!(base64url_decode_flexible("AQ="), None, "Invalid padded length must be rejected (`F567`)");

    // F565: Multi-line mixed Base32 + `otpauth://` URI MUST preserve BOTH seeds (never silently drop line 1)!
    let mixed_multiline = "JBSWY3DPEHPK3PXP\notpauth://totp/Second:bob?secret=KRUGS4ZANFZSAYJA&issuer=Second";
    let parsed_mixed = keyfold_crypto::parse_otp_inputs_lossless(mixed_multiline).unwrap();
    assert_eq!(parsed_mixed.len(), 2, "Both Base32 and otpauth lines must be parsed losslessly (`F565`)");
    assert_eq!(parsed_mixed[0].secret.as_str(), "JBSWY3DPEHPK3PXP");
    assert_eq!(parsed_mixed[1].secret.as_str(), "KRUGS4ZANFZSAYJA");
    // Prefixed single-line URI MUST fail lossless parsing so caller preserves full raw string + warns (`F566`)!
    assert!(
        keyfold_crypto::parse_otp_inputs_lossless("OTP: otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8").is_err(),
        "Prefixed OTP URI must not silently strip prefix/params in lossless parser (`F566`)"
    );

    let real_pk = keyfold_crypto::create_passkey_credential("f562.example", true).unwrap();
    let real_pk_b64 = base64url_encode(real_pk.private_key_pkcs8.as_der());

    // F562 (arbitrary `privateKeyPkcs8Der` field name in unknown `public-key` cred),
    // F563 (type-less passkey object), F566 (prefixed TOTP URI preserves algorithm=SHA256&digits=8 & warns),
    // F568 (conflicting `account`/`accountId` and `item`/`itemId` collection aliases),
    // F569 (duplicate account ID & duplicate item ID emit conflict warnings),
    // F567 (passkey with interior `=` padding `AQ==Ag==` credentialId is rejected & warns).
    let cxf = format!(
        r#"{{
  "version": {{"major": 1, "minor": 0}},
  "exporterName": "R31",
  "timestamp": 1765950000,
  "accounts": [
    {{
      "id": "dup-acc",
      "fullName": "FirstVault",
      "collections": [
        {{
          "id": "col-conflict-alias",
          "title": "AliasCol",
          "items": [
            {{"account": "dup-acc", "accountId": "other-acc", "item": "it-f562"}},
            {{"item": "it-f562", "itemId": "it-f563"}}
          ]
        }}
      ],
      "items": [
        {{
          "id": "it-f562",
          "title": "F562 Arbitrary Key Name",
          "scope": {{"urls": ["https://f562.example"]}},
          "credentials": [
            {{"type": "basic-auth", "username": "alice"}},
            {{"type": "public-key", "rpId": "f562.example", "credentialId": "AQID", "userHandle": "AA", "privateKeyPkcs8Der": "{real_pk_b64}"}}
          ]
        }},
        {{
          "id": "it-f563",
          "title": "F563 Typeless Passkey",
          "scope": {{"urls": ["https://f563.example"]}},
          "credentials": [
            {{"type": "basic-auth", "username": "bob"}},
            {{"credentialId": "AQID", "rpId": "f563.example", "userHandle": "AA", "key": "{real_pk_b64}"}}
          ]
        }},
        {{
          "id": "it-f566",
          "title": "F566 Prefixed TOTP",
          "scope": {{"urls": ["https://f566.example"]}},
          "credentials": [
            {{"type": "basic-auth", "username": "otpuser", "password": "pw"}},
            {{"type": "totp", "secret": "OTP: otpauth://totp/A?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8"}}
          ]
        }},
        {{
          "id": "it-f567",
          "title": "F567 Bad Pad Passkey",
          "scope": {{"urls": ["https://f567.example"]}},
          "credentials": [
            {{"type": "passkey", "credentialId": "AQ==Ag==", "rpId": "f567.example", "userHandle": "AA", "key": "{real_pk_b64}"}}
          ]
        }},
        {{
          "id": "it-dup",
          "title": "Dup Item 1",
          "credentials": [{{"type": "basic-auth", "username": "u1", "password": "p1"}}]
        }},
        {{
          "id": "it-dup",
          "title": "Dup Item 2",
          "credentials": [{{"type": "basic-auth", "username": "u2", "password": "p2"}}]
        }}
      ]
    }},
    {{
      "id": "dup-acc",
      "fullName": "SecondVault",
      "collections": [],
      "items": [
        {{
          "id": "it-acc2",
          "title": "Acc2 Item",
          "credentials": [{{"type": "basic-auth", "username": "u3", "password": "p3"}}]
        }}
      ]
    }}
  ]
}}"#
    );

    let prev = reg
        .parse_for_provider("cxf", "r31.cxf", cxf.as_bytes())
        .unwrap();
    let serialized = prev.to_json_string();
    assert!(
        !serialized.contains(&real_pk_b64),
        "PKCS#8 private key in unknown/typeless credential MUST NEVER leak into preview JSON (`F562`/`F563`)"
    );
    let f562 = prev.items.iter().find(|i| i.source_id == "it-f562").unwrap();
    assert!(f562.source_had_passkeys, "F562 must mark source_had_passkeys");
    assert_eq!(f562.source_vault, "FirstVault", "Conflicting collection aliases must NOT attach (`F568`)");
    let f563 = prev.items.iter().find(|i| i.source_id == "it-f563").unwrap();
    assert!(f563.source_had_passkeys, "Typeless passkey must mark source_had_passkeys (`F563`)");
    let f566 = prev.items.iter().find(|i| i.source_id == "it-f566").unwrap();
    assert!(f566.totp_secret.is_empty(), "Prefixed URI must NOT silently downgrade to SHA1/6 (`F566`)");
    assert!(
        f566.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains("algorithm=SHA256&digits=8")),
        "Prefixed TOTP URI must be preserved in protected field (`F566`)"
    );
    assert!(prev.summary.warnings.iter().any(|w| w.starts_with("review_input:invalid_totp:")), "F566 must warn");
    assert!(prev.items.iter().all(|i| i.source_id != "it-f567"), "Interior-padded credentialId passkey must be rejected (`F567`)");
    assert!(prev.summary.warnings.iter().any(|w| w.contains("malformed_collection_item")), "F568 must warn");
    assert!(prev.summary.warnings.iter().any(|w| w.contains("duplicate_account_id_conflict")), "F569 must warn on dup account ID");
    assert!(prev.summary.warnings.iter().any(|w| w.contains("duplicate_item_id_conflict")), "F569 must warn on dup item ID");
}

#[test]
fn round32_custom_fields_pk_cr_totp_nested_unknown_userinfo_dup_acc_and_col_cap() {
    let reg = MigrationRegistry::default();

    // F578: Standalone CR (`\r`) between two Base32 OTP seeds MUST split into TWO separate seeds,
    // NEVER concatenate them into one bogus Base32 seed!
    let cr_seeds = "JBSWY3DPEHPK3PXP\rGEZDGNBVGY3TQOJQ";
    let parsed_cr = keyfold_crypto::parse_otp_inputs_lossless(cr_seeds).unwrap();
    assert_eq!(parsed_cr.len(), 2, "Standalone CR must split two OTP seeds (`F578`)");
    assert_eq!(parsed_cr[0].secret.as_str(), "JBSWY3DPEHPK3PXP");
    assert_eq!(parsed_cr[1].secret.as_str(), "GEZDGNBVGY3TQOJQ");

    // F583 + F581 (Apple CSV): Base32 line 1 + HOTP line 2 preserves FULL raw cell in protected
    // field AND warns; URL with embedded userinfo `https://alice:tok32@csv32.example/` preserves
    // URL credentials in protected field AND warns while keeping `csv32.example` for autofill!
    let apple_csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
                     MixedOtpRow,https://alice:tok32@csv32.example/login,alice,Pw32!,note,\"JBSWY3DPEHPK3PXP\notpauth://hotp/B:bob?secret=GEZDGNBVGY3TQOJQ&counter=1\"\n";
    let csv_prev = reg
        .parse_for_provider("apple_passwords", "apple32.csv", apple_csv.as_bytes())
        .unwrap();
    let row = &csv_prev.items[0];
    assert_eq!(row.domains, vec!["csv32.example".to_string()]);
    assert!(
        row.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains("JBSWY3DPEHPK3PXP") && f.value.contains("otpauth://hotp/")),
        "Base32 + HOTP Apple CSV cell MUST preserve full raw value (`F583`)"
    );
    assert!(
        row.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value.contains("alice:tok32@csv32.example")),
        "Apple CSV URL embedded userinfo MUST be preserved in protected field (`F581`)"
    );
    assert!(csv_prev.summary.warnings.iter().any(|w| w.contains("invalid_totp")));
    assert!(csv_prev.summary.warnings.iter().any(|w| w.contains("url_embedded_userinfo")));

    let real_pk = keyfold_crypto::create_passkey_credential("cf32.example", true).unwrap();
    let real_pk_b64 = base64url_encode(real_pk.private_key_pkcs8.as_der());

    // F576 (custom-fields Passkey private key), F579 (nested recoveryCode next to `value`),
    // F581 (CXF scope.urls embedded userinfo), F582 (duplicate account ID isolated into own vault),
    // F584 (large collection title + 500 duplicate links uses compact deduplicated storage).
    let big_title = "V".repeat(4096);
    let dup_links = (0..500)
        .map(|_| r#"{"item":"it-cf32"}"#)
        .collect::<Vec<_>>()
        .join(",");
    let cxf = format!(
        r#"{{
  "version": {{"major": 1, "minor": 0}},
  "exporterName": "R32",
  "timestamp": 1765951000,
  "accounts": [
    {{
      "id": "same-acc-32",
      "fullName": "Personal32",
      "collections": [
        {{"id": "big-col", "title": "{big_title}", "items": [{dup_links}]}}
      ],
      "items": [
        {{
          "id": "it-cf32",
          "title": "F576 Custom Fields Passkey",
          "scope": {{"urls": ["https://alice:tok32@cf32.example/app", "https://safe32.example/@alice"]}},
          "credentials": [
            {{"type": "basic-auth", "username": "alice", "password": "pw"}},
            {{
              "type": "custom-fields",
              "label": "Passkey",
              "fields": [
                {{"label": "rpId", "fieldType": "string", "value": "cf32.example"}},
                {{"label": "credentialId", "fieldType": "string", "value": "AQID"}},
                {{"label": "userHandle", "fieldType": "string", "value": "AA"}},
                {{"label": "privateKeyPkcs8", "fieldType": "concealed-string", "value": "{real_pk_b64}"}}
              ]
            }},
            {{
              "type": "vendor-account",
              "account": {{"value": "alice", "recoveryCode": "backup-secret-32"}}
            }}
          ]
        }},
        {{
          "id": "it-p32",
          "title": "Personal Uncollected",
          "credentials": [{{"type": "basic-auth", "username": "p32", "password": "pw1"}}]
        }}
      ]
    }},
    {{
      "id": "same-acc-32",
      "fullName": "Work32",
      "collections": [],
      "items": [
        {{
          "id": "it-w32",
          "title": "Work Uncollected",
          "credentials": [{{"type": "basic-auth", "username": "w32", "password": "pw2"}}]
        }}
      ]
    }}
  ]
}}"#
    );

    let prev = reg
        .parse_for_provider("cxf", "r32.cxf", cxf.as_bytes())
        .unwrap();
    let serialized = prev.to_json_string();
    assert!(
        !serialized.contains(&real_pk_b64),
        "Passkey private key inside custom-fields MUST NEVER enter preview JSON (`F576`)"
    );
    let cf32 = prev.items.iter().find(|i| i.source_id == "it-cf32").unwrap();
    assert!(cf32.source_had_passkeys, "F576 must mark source_had_passkeys");
    assert_eq!(cf32.domains, vec!["cf32.example".to_string(), "safe32.example".to_string()]);
    // B3: Unrecognized `vendor-account` credential is skipped cleanly with warning + damaged flag!
    assert!(cf32.has_damaged_credentials);
    assert!(
        prev.summary.warnings.iter().any(|w| w.ends_with(":vendor-account")),
        "Unrecognized vendor-account credential MUST emit skip warning (`B3`): {:?}",
        prev.summary.warnings
    );
    assert!(
        !cf32.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "backup-secret-32"),
        "Skipped unknown credential MUST NOT flatten fields into custom sections (`B3`)"
    );
    let userinfo_fields: Vec<_> = cf32
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.label == "URL Credentials")
        .collect();
    assert_eq!(userinfo_fields.len(), 1, "Only authority userinfo (NOT path `/@alice`) triggers URL Credentials (`F581`)");
    assert!(userinfo_fields[0].value.contains("alice:tok32@cf32.example"));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("url_embedded_userinfo")));

    // F582: Duplicate account ID keeps Personal32 and Work32 items in their own isolated vaults!
    let p32 = prev.items.iter().find(|i| i.source_id == "it-p32").unwrap();
    let w32 = prev.items.iter().find(|i| i.source_id == "it-w32").unwrap();
    assert_eq!(p32.source_vault, "Personal32");
    assert_eq!(w32.source_vault, "Work32", "Duplicate account ID second account MUST stay isolated in Work32 (`F582`)");
    assert!(prev.summary.warnings.iter().any(|w| w.contains("duplicate_account_id_conflict")));
}

#[test]
fn round33_meta_pk_guard_placeholder_userinfo_extra_editable_tab_totp_dup_ref_and_non_ascii_uuid() {
    let reg = MigrationRegistry::default();

    // F595: `otpauth://` URI followed by `\t<SECOND_BASE32>` MUST fail lossless parsing (never
    // concatenate the second seed onto the first!) so CSV/CXF preserves raw value + warns!
    assert!(
        keyfold_crypto::parse_otp_inputs_lossless(
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\tGEZDGNBVGY3TQOJQ"
        )
        .is_err(),
        "otpauth URI with trailing tab + Base32 seed MUST fail lossless parse (`F595`)"
    );

    // F607: Non-ASCII 36-byte string with UUID hyphen positions MUST NOT panic in CXF export!
    let mut non_ascii_item = MigratedVaultItem {
        source_id: "a\u{00e9}12345-1234-1234-1234-123456789012".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "NonAsciiId33".to_string(),
        domains: vec!["nonascii33.example".to_string()],
        username: "u33".to_string(),
        password: "p33".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: Vec::new(),
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    assert_eq!(non_ascii_item.source_id.len(), 36);
    let exported_non_ascii = providers::cxf::export_items_to_cxf_json("Keyfold", &[non_ascii_item.clone()], 1765952000);
    assert!(exported_non_ascii.contains("NonAsciiId33"));
    non_ascii_item.source_id.clear();

    let real_pk = keyfold_crypto::create_passkey_credential("r33.example", true).unwrap();
    let real_pk_b64 = base64url_encode(real_pk.private_key_pkcs8.as_der());

    // F591 (Keyfold API section carrying DER PKCS#8 private key MUST be blocked),
    // F599 (Passkey section WITHOUT private key carrying recoveryCode MUST be preserved),
    // F592 (placeholder same-host URL with embedded userinfo `https://alice:tok33@r33.example/`),
    // F593 (known basic-auth.password EditableField carrying extra `recoveryCode`),
    // F598 (explicit `{"account":"dup33","item":"x33"}` under duplicate account IDs MUST NOT bind to Account #0),
    // F600 (outer-TOTP digits:6 with 2 URIs preserves each URI's own issuer & account).
    let cxf = format!(
        r#"{{
  "version": {{"major": 1, "minor": 0}},
  "exporterName": "R33",
  "timestamp": 1765952000,
  "accounts": [
    {{
      "id": "dup33",
      "fullName": "AccZeroVault",
      "collections": [],
      "items": [
        {{
          "id": "x33",
          "title": "F591 F592 F593 F599 F600 Item",
          "scope": {{"urls": ["https://r33.example"]}},
          "credentials": [
            {{
              "type": "basic-auth",
              "username": {{"value": "alice33"}},
              "password": {{"fieldType": "concealed-string", "value": "primary33", "recoveryCode": "backup-33"}}
            }},
            {{
              "type": "basic-auth",
              "urls": ["https://alice:tok33@r33.example/"]
            }},
            {{
              "type": "custom-fields",
              "label": "Keyfold API",
              "fields": [
                {{"label": "rpId", "fieldType": "string", "value": "r33.example"}},
                {{"label": "credentialId", "fieldType": "string", "value": "AQID"}},
                {{"label": "userHandle", "fieldType": "string", "value": "AA"}},
                {{"label": "privateKeyPkcs8", "fieldType": "concealed-string", "value": "{real_pk_b64}"}}
              ]
            }},
            {{
              "type": "custom-fields",
              "label": "Passkey",
              "fields": [
                {{"label": "rpId", "fieldType": "string", "value": "r33.example"}},
                {{"label": "Recovery Code", "fieldType": "concealed-string", "value": "KEEP-PASSKEY-RECOVERY-33"}}
              ]
            }},
            {{
              "type": "totp",
              "digits": 6,
              "issuer": "OuterIssuer",
              "username": "outerUser",
              "secret": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\notpauth://totp/Cloudflare:ops?secret=KRUGS4ZANFZSAYJA&issuer=Cloudflare"
            }}
          ]
        }}
      ]
    }},
    {{
      "id": "dup33",
      "fullName": "AccOneVault",
      "collections": [
        {{"id": "col-dup33", "title": "SecondAccCol", "items": [{{"account": "dup33", "item": "x33"}}]}}
      ],
      "items": [
        {{
          "id": "x33",
          "title": "AccOne X33",
          "credentials": [{{"type": "basic-auth", "username": "u1", "password": "p1"}}]
        }}
      ]
    }}
  ]
}}"#
    );

    let prev = reg
        .parse_for_provider("cxf", "r33.cxf", cxf.as_bytes())
        .unwrap();
    let serialized = prev.to_json_string();
    assert!(
        !serialized.contains(&real_pk_b64),
        "Keyfold API section carrying DER PKCS#8 private key MUST NOT leak (`F591`)"
    );
    let item0 = prev.items.iter().find(|i| i.title == "F591 F592 F593 F599 F600 Item").unwrap();
    assert_eq!(item0.source_vault, "AccZeroVault", "Ambiguous explicit ref under duplicate account ID MUST NOT hijack Account #0 (`F598`)");
    assert_eq!(item0.password, "primary33");
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "backup-33"),
        "Extra sibling member on known basic-auth.password EditableField MUST be preserved (`F593`)"
    );
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("alice:tok33@r33.example")),
        "Same-host placeholder URL embedded userinfo MUST be preserved (`F592`)"
    );
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "KEEP-PASSKEY-RECOVERY-33"),
        "Non-private-key Passkey custom section MUST NOT be discarded (`F599`)"
    );
    let otp_vals: Vec<&str> = item0
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(otp_vals.len(), 2);
    assert!(otp_vals[0].contains("GitHub:alice") && otp_vals[0].contains("issuer=GitHub"), "F600 first URI must keep own issuer/account: {:?}", otp_vals);
    assert!(otp_vals[1].contains("Cloudflare:ops") && otp_vals[1].contains("issuer=Cloudflare"), "F600 second URI must keep own issuer/account: {:?}", otp_vals);
    assert!(prev.summary.warnings.iter().any(|w| w.contains("extra_editable_field_member")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("url_embedded_userinfo")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("ambiguous_duplicate_account_ref")));
    let summary = prev.summary.to_json();
    assert!(summary.get("warnings").unwrap().as_array().unwrap().iter()
        .any(|w| w.as_str().is_some_and(|v| v.starts_with("review_input:unresolved_collection_link:"))));
}

#[test]
fn round34_pem_jwk_empty_pk_cred_alias_unconsumed_userinfo_1p_totp_ws_pw_and_budgets() {
    let reg = MigrationRegistry::default();

    // (1) `F609` + `F620` + `F610` + `F611` + `F612`:
    // - PEM & JWK private keys in Passkey custom-fields blocked (while normal SSH PEM preserved!)
    // - Empty `privateKey` placeholder in Passkey section MUST NOT drop recovery code (`F620`)
    // - `basicAuthentication` alias audited identically to `basic-auth` (`F610`)
    // - Top-level unconsumed `recoveryCode` + `extensions` on known creds preserved + warned (`F611`)
    // - Server/Database additional URLs strip embedded userinfo while full URL stays masked (`F612`)
    let pem_pk = "-----BEGIN PRIVATE KEY-----\\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgR34TESTKEY1234567890\\n-----END PRIVATE KEY-----";
    let jwk_pk = r#"{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AAAA\",\"y\":\"BBBB\",\"d\":\"R34JWKSECRET\"}"#;
    let ssh_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\\nNORMAL_SSH_KEY_R34\\n-----END OPENSSH PRIVATE KEY-----";
    let cxf = format!(
        r#"{{
  "version": {{"major": 1, "minor": 0}},
  "exporterName": "R34Test",
  "timestamp": 1760000000,
  "accounts": [{{
    "id": "acc34",
    "fullName": "R34Vault",
    "items": [
      {{
        "id": "item-pem-jwk-empty",
        "title": "R34 Passkey Sections & Alias Audit",
        "scope": {{"urls": ["https://r34.example"]}},
        "credentials": [
          {{
            "type": "basicAuthentication",
            "username": {{"value": "alice34"}},
            "password": {{"value": "prim34", "recoveryCode": "alias-editable-backup34"}},
            "recoveryCode": "top-level-recovery34",
            "extensions": {{"backupHint": "ext-secret34"}}
          }},
          {{
            "type": "custom-fields",
            "label": "Passkey",
            "fields": [
              {{"label": "rpId", "fieldType": "string", "value": "r34.example"}},
              {{"label": "credentialId", "fieldType": "string", "value": "Y3JlZDM0"}},
              {{"label": "PEM", "fieldType": "concealed-string", "value": "{pem_pk}"}}
            ]
          }},
          {{
            "type": "custom-fields",
            "label": "WebAuthn Backup",
            "fields": [
              {{"label": "rpId", "fieldType": "string", "value": "r34.example"}},
              {{"label": "JWK", "fieldType": "concealed-string", "value": "{jwk_pk}"}}
            ]
          }},
          {{
            "type": "custom-fields",
            "label": "SSH Keys",
            "fields": [
              {{"label": "PEM", "fieldType": "concealed-string", "value": "{ssh_pem}"}}
            ]
          }},
          {{
            "type": "custom-fields",
            "label": "Passkey Recovery",
            "fields": [
              {{"label": "rpId", "fieldType": "string", "value": "r34.example"}},
              {{"label": "privateKey", "fieldType": "concealed-string", "value": ""}},
              {{"label": "Recovery Code", "fieldType": "concealed-string", "value": "KEEP-EMPTY-PK-RECOVERY-34"}}
            ]
          }}
        ]
      }},
      {{
        "id": "db-userinfo-34",
        "title": "R34 DB Userinfo",
        "scope": {{"urls": ["https://db.r34.example:5432/", "https://alice:tok34@db.r34.example:5433/", "https://bob:secret34@backup.r34.example/"]}},
        "credentials": [
          {{
            "type": "custom-fields",
            "id": "a2V5Zm9sZC5tZXRhLmRhdGFiYXNl",
            "label": "Keyfold Database",
            "fields": [
              {{"label": "host", "fieldType": "string", "value": "db.r34.example"}},
              {{"label": "port", "fieldType": "string", "value": "5432"}}
            ]
          }}
        ]
      }}
    ]
  }}]
}}"#
    );
    let prev = reg
        .parse_for_provider("cxf", "r34.cxf", cxf.as_bytes())
        .unwrap();
    let ser = prev.to_json_string();
    assert!(!ser.contains("R34TESTKEY1234567890"), "PEM private key in Passkey custom section MUST NOT leak (`F609`)");
    assert!(!ser.contains("R34JWKSECRET"), "JWK private key in Passkey custom section MUST NOT leak (`F609`)");
    let item0 = prev.items.iter().find(|i| i.title == "R34 Passkey Sections & Alias Audit").unwrap();
    assert!(item0.source_had_passkeys);
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.contains("NORMAL_SSH_KEY_R34")),
        "Normal SSH PEM field outside Passkey section MUST remain intact (`F609`)"
    );
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "KEEP-EMPTY-PK-RECOVERY-34"),
        "Empty privateKey placeholder MUST NOT drop Passkey recovery section (`F620`)"
    );
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "alias-editable-backup34"),
        "basicAuthentication alias EditableField extra member MUST be preserved (`F610`)"
    );
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "top-level-recovery34"),
        "Top-level unconsumed recoveryCode MUST be preserved (`F611`)"
    );
    assert!(
        item0.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "ext-secret34"),
        "Top-level credential extensions MUST be preserved (`F611`)"
    );
    assert!(prev.summary.warnings.iter().any(|w| w.contains("extra_editable_field_member")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("extra_credential_member_basic-auth_recoveryCode")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("extra_credential_member_basic-auth_extensions")));

    let db_item = prev.items.iter().find(|i| i.title == "R34 DB Userinfo").unwrap();
    let plain_url_fields: Vec<&str> = db_item
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "url")
        .map(|f| f.value.as_str())
        .collect();
    assert!(plain_url_fields.iter().any(|u| *u == "https://db.r34.example:5433/"), "Stripped same-host alt port URL missing: {:?}", plain_url_fields);
    assert!(plain_url_fields.iter().any(|u| *u == "https://backup.r34.example/"), "Stripped backup host URL missing: {:?}", plain_url_fields);
    assert!(plain_url_fields.iter().all(|u| !u.contains("tok34") && !u.contains("secret34")), "Plain URL fields MUST NOT expose embedded userinfo (`F612`): {:?}", plain_url_fields);
    assert!(db_item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("bob:secret34@backup.r34.example")));

    // (2) `F613` + `F614`: 1Password CSV & 1PUX preserve full SHA256/8/60 TOTP, warn+protect SHA512/HOTP,
    // and preserve leading/trailing & whitespace-only CSV passwords!
    let op_csv = "Title,Website,Username,Password,OTPAuth,Type\n\
FullTotp,https://totp34.example,alice,\"  leadTrail 34  \",\"otpauth://totp/Site:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60\",Login\n\
SpacePw,https://space34.example,bob,\"   \",\"otpauth://totp/Bank:bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=6&period=30\",Login\n";
    let csv_prev = reg
        .parse_for_provider("onepassword", "r34.csv", op_csv.as_bytes())
        .unwrap();
    let full_totp = csv_prev.items.iter().find(|i| i.title == "FullTotp").unwrap();
    assert_eq!(full_totp.password, "  leadTrail 34  ", "1Password CSV MUST preserve leading/trailing password spaces (`F614`)");
    assert!(
        full_totp.totp_secret.contains("algorithm=SHA256")
            && full_totp.totp_secret.contains("digits=8")
            && full_totp.totp_secret.contains("period=60"),
        "1Password CSV MUST preserve full TOTP params (`F613`): {}",
        full_totp.totp_secret
    );
    let space_pw = csv_prev.items.iter().find(|i| i.title == "SpacePw").unwrap();
    assert_eq!(space_pw.password, "   ", "1Password CSV MUST preserve whitespace-only password (`F614`)");
    assert!(space_pw.totp_secret.is_empty());
    assert!(
        space_pw.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("algorithm=SHA512")),
        "Uncomputable 1Password SHA512 OTP MUST be preserved as concealed field (`F613`)"
    );
    assert!(csv_prev.summary.warnings.iter().any(|w| w.contains("invalid_totp")));

    let op_1pux_json = r#"{
      "accounts": [{
        "vaults": [{
          "attrs": {"name": "Personal"},
          "items": [{
            "uuid": "u34",
            "categoryUuid": "001",
            "overview": {"title": "1PUX Full TOTP", "url": "https://pux34.example"},
            "details": {
              "loginFields": [{"designation": "username", "value": "u"}, {"designation": "password", "value": "p"}],
              "sections": [{
                "title": "Auth",
                "fields": [
                  {"id": "otp1", "title": "2FA", "value": {"totp": "otpauth://totp/Site:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60"}},
                  {"id": "otp2", "title": "Legacy HOTP", "value": {"totp": "otpauth://hotp/Legacy?secret=JBSWY3DPEHPK3PXP&counter=1"}}
                ]
              }]
            }
          }]
        }]
      }]
    }"#;
    let pux_prev = reg
        .parse_for_provider("onepassword", "export.data.json", op_1pux_json.as_bytes())
        .unwrap();
    assert!(pux_prev.items[0].totp_secret.contains("algorithm=SHA256") && pux_prev.items[0].totp_secret.contains("digits=8") && pux_prev.items[0].totp_secret.contains("period=60"));
    assert!(pux_prev.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value.contains("otpauth://hotp/")));
    assert!(pux_prev.summary.warnings.iter().any(|w| w.contains("invalid_totp")));

    // (3) `F615`: Oversized vault name memory amplification (> 32 MiB expanded) cleanly rejected!
    let big_vault_name = "V".repeat(512 * 1024);
    let mut amp_items = String::new();
    for idx in 0..80 {
        if idx > 0 {
            amp_items.push(',');
        }
        amp_items.push_str(&format!(
            r#"{{"id":"i{idx}","title":"T{idx}","credentials":[{{"type":"basic-auth","username":"u","password":"p"}}]}}"#
        ));
    }
    let amp_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"{big_vault_name}","items":[{amp_items}]}}]}}"#
    );
    let amp_err = reg
        .parse_for_provider("cxf", "amp34.cxf", amp_cxf.as_bytes())
        .unwrap_err();
    assert_eq!(amp_err, MigrationError::InputTooLarge, "Vault name amplification MUST be rejected (`F615`)");

    // (4) `F616`: Single item with 50 KiB title and 2,500 malformed creds caps warning count & length!
    let big_title = "T".repeat(50 * 1024);
    let mut bad_creds = String::new();
    for idx in 0..2500 {
        if idx > 0 {
            bad_creds.push(',');
        }
        bad_creds.push_str("123");
    }
    let warn_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[{{"id":"i1","title":"{big_title}","credentials":[{bad_creds}]}}]}}]}}"#
    );
    let warn_prev = reg
        .parse_for_provider("cxf", "warn34.cxf", warn_cxf.as_bytes())
        .unwrap();
    assert_eq!(warn_prev.summary.warnings.len(), 2049, "Warnings MUST be capped at MAX_CXF_WARNINGS + sentinel (`F616`)");
    assert_eq!(warn_prev.summary.warnings[0], "credential_not_imported");
    assert_eq!(warn_prev.summary.warnings.iter().filter(|w| *w == "credential_not_imported").count(), 1);
    assert_eq!(
        warn_prev.summary.warnings.last().map(String::as_str),
        Some("warnings_truncated:additional_migration_warnings_omitted")
    );
    assert!(warn_prev.summary.warnings.iter().all(|w| w.chars().count() <= 384));
}

#[test]
fn round35_mislabeled_api_pk_1pux_hist_valueless_field_swift_wrapper_dup_pw_multi_custom_otp_budgets_and_proto_rel_url() {
    let reg = MigrationRegistry::default();
    let real_pk = keyfold_crypto::create_passkey_credential("r35.example", true).unwrap();
    let real_pk_b64 = base64url_encode(real_pk.private_key_pkcs8.as_der());
    let real_cid_b64 = base64url_encode(&real_pk.credential_id);

    // (1) `F622` + `F624` + `F625` + `F627` + `F630`:
    // - `type: "api-key"` carrying Passkey fields + real PKCS#8 `key` MUST be blocked (`F622`)
    // - `custom-fields` object missing `"value"` with `recoveryCode` MUST be preserved + warned (`F624`)
    // - Swift enum wrapper `_0` sibling `recoveryCode` MUST be preserved + warned (`F625`)
    // - `custom-fields` `fieldType: "totp"` with multi-line Base32 seeds MUST split into 2 OTP fields (`F627`)
    // - Protocol-relative `//alice:secret35@api.example/v1` MUST strip userinfo from endpoint & protect full URL (`F630`)
    let cxf = format!(
        r#"{{
  "version": {{"major": 1, "minor": 0}},
  "exporterName": "R35Test",
  "timestamp": 1760000000,
  "accounts": [{{
    "id": "acc35",
    "fullName": "R35Vault",
    "items": [
      {{
        "id": "i35-1",
        "title": "R35 Security & Swift Wrapper",
        "scope": {{"urls": ["https://r35.example"]}},
        "credentials": [
          {{
            "basicAuthentication": {{
              "_0": {{"username": {{"value": "alice35"}}, "password": {{"value": "pw35"}}}},
              "recoveryCode": "swift-wrapper-backup35"
            }}
          }},
          {{
            "type": "api-key",
            "rpId": "r35.example",
            "credentialId": "{real_cid_b64}",
            "userHandle": "dXNlcg",
            "key": "{real_pk_b64}"
          }},
          {{
            "type": "custom-fields",
            "label": "Extra",
            "fields": [
              {{"label": "Recovery", "fieldType": "concealed-string", "recoveryCode": "no-value-backup35"}},
              {{"label": "EmptyPlaceholder", "fieldType": "concealed-string"}},
              {{"label": "DualSeeds", "fieldType": "totp", "value": "JBSWY3DPEHPK3PXP\nGEZDGNBVGY3TQOJQ"}}
            ]
          }}
        ]
      }},
      {{
        "id": "i35-api",
        "title": "R35 ProtoRel API",
        "credentials": [
          {{
            "type": "api-key",
            "key": {{"value": "sk-35-valid"}},
            "url": {{"value": "//alice:secret35@api.r35.example/v1"}}
          }}
        ]
      }}
    ]
  }}]
}}"#
    );
    let prev = reg
        .parse_for_provider("cxf", "r35.cxf", cxf.as_bytes())
        .unwrap();
    let ser = prev.to_json_string();
    assert!(!ser.contains(&real_pk_b64), "Mislabeled api-key carrying Passkey PKCS#8 key MUST NOT leak (`F622`)");
    let item1 = prev.items.iter().find(|i| i.title == "R35 Security & Swift Wrapper").unwrap();
    assert!(item1.source_had_passkeys, "Mislabeled api-key Passkey MUST mark source_had_passkeys (`F622`)");
    assert!(
        item1.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "swift-wrapper-backup35"),
        "Swift _0 wrapper sibling recoveryCode MUST be preserved (`F625`)"
    );
    assert!(
        item1.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "no-value-backup35"),
        "Valueless custom-field extra secret MUST be preserved (`F624`)"
    );
    let custom_otps: Vec<&str> = item1
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(custom_otps, vec!["JBSWY3DPEHPK3PXP", "GEZDGNBVGY3TQOJQ"], "Multi-line Base32 custom OTP MUST split into 2 OTP fields (`F627`)");
    assert!(prev.summary.warnings.iter().any(|w| w.contains("unrecognized_passkey_payload")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("extra_wrapper_member_basic-auth_recoveryCode")));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("extra_editable_field_member_Recovery_recoveryCode")));
    assert!(!prev.summary.warnings.iter().any(|w| w.contains("EmptyPlaceholder")));

    let api_item = prev.items.iter().find(|i| i.title == "R35 ProtoRel API").unwrap();
    assert_eq!(api_item.dev_meta.endpoint, "//api.r35.example/v1", "Protocol-relative API URL MUST strip embedded userinfo (`F630`)");
    assert!(
        api_item.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "//alice:secret35@api.r35.example/v1"),
        "Full protocol-relative credential URL MUST be preserved as protected field (`F630`)"
    );

    // (2) `F623`: Non-empty 1PUX `details.passwordHistory` MUST emit shred-blocking warning!
    let pux_hist = r#"{
      "accounts": [{
        "vaults": [{
          "attrs": {"name": "Personal"},
          "items": [{
            "uuid": "hist35",
            "categoryUuid": "001",
            "overview": {"title": "HistLogin", "url": "https://hist35.example"},
            "details": {
              "loginFields": [{"designation": "username", "value": "u"}, {"designation": "password", "value": "curPw"}],
              "passwordHistory": [{"value": "oldPw1", "time": 1700000000}]
            }
          }]
        }]
      }]
    }"#;
    let hist_prev = reg
        .parse_for_provider("onepassword", "export.data.json", pux_hist.as_bytes())
        .unwrap();
    assert!(
        hist_prev.summary.warnings.iter().any(|w| w.contains("password_history_not_migrated")),
        "Non-empty 1PUX passwordHistory MUST warn to block auto-shred (`F623`): {:?}",
        hist_prev.summary.warnings
    );

    // (3) `F626`: Duplicate CSV `Password,Password` columns MUST NOT let trailing whitespace overwrite real password!
    let dup_pw_csv = "Title,Website,Username,Password,Password\nSite35,https://dup35.example,alice,realPassword35,\"   \"\n";
    let dup_prev = reg
        .parse_for_provider("onepassword", "dup35.csv", dup_pw_csv.as_bytes())
        .unwrap();
    assert_eq!(dup_prev.items[0].password, "realPassword35", "Trailing whitespace password col MUST NOT overwrite real password (`F626`)");
    assert!(dup_prev.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "   "));
    assert!(dup_prev.summary.warnings.iter().any(|w| w.contains("duplicate_password_column")));

    // (4) `F628`: Single CXF item splitting into 80 passkey logins with 512 KiB vault name hits budget BEFORE allocating!
    let big_vault = "V".repeat(512 * 1024);
    let mut split_creds = String::new();
    for idx in 0..80u8 {
        if idx > 0 {
            split_creds.push(',');
        }
        let cid_idx = base64url_encode(&[idx, 0x35, 0x62, 0x80]);
        split_creds.push_str(&format!(
            r#"{{"type":"passkey","credentialId":"{cid_idx}","rpId":"b{idx}.r35.example","username":"u{idx}","userHandle":"dQ","key":"{real_pk_b64}"}}"#
        ));
    }
    let split_amp = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"{big_vault}","items":[{{"id":"s1","title":"SplitAmp","credentials":[{split_creds}]}}]}}]}}"#
    );
    assert_eq!(
        reg.parse_for_provider("cxf", "split35.cxf", split_amp.as_bytes()).unwrap_err(),
        MigrationError::InputTooLarge,
        "Split-item vault name amplification MUST hit budget (`F628`)"
    );

    // (5) `B1`: Without cross-item passkey backfill, 512 KiB username on item 0 is NOT copied into items 1..80!
    let big_user = "U".repeat(512 * 1024);
    let mut pk_items = format!(
        r#"{{"id":"p0","title":"PK0","credentials":[{{"type":"passkey","credentialId":"{real_cid_b64}","rpId":"r35.example","username":"{big_user}","userHandle":"dQ","key":"{real_pk_b64}"}}]}}"#
    );
    for idx in 1..80 {
        pk_items.push_str(&format!(
            r#",{{"id":"p{idx}","title":"PK{idx}","credentials":[{{"type":"passkey","credentialId":"{real_cid_b64}","rpId":"r35.example","username":"","userHandle":"dQ","key":"{real_pk_b64}"}}]}}"#
        ));
    }
    let backfill_amp = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[{pk_items}]}}]}}"#
    );
    let no_amp = reg.parse_for_provider("cxf", "backfill35.cxf", backfill_amp.as_bytes()).unwrap();
    assert_eq!(no_amp.items.len(), 80);
    assert!(no_amp.items[1..].iter().all(|it| it.username.is_empty()), "B1: zero cross-item username amplification");

    // (6) `F631`: Multiple distinct `data=` params on `otpauth-migration://` MUST fail lossless parse!
    // Entry A: secret "1234567890" (10 bytes), Entry B: secret "ABCDEFGHIJ" (10 bytes)
    let mig_a = "ChEKCjEyMzQ1Njc4OTASAWEwAg==";
    let mig_b = "ChEKCkFCQ0RFRkdISUoSAWIwAg==";
    assert!(keyfold_crypto::parse_otp_inputs_lossless(&format!("otpauth-migration://offline?data={mig_a}")).is_ok());
    assert!(
        keyfold_crypto::parse_otp_inputs_lossless(&format!("otpauth-migration://offline?data={mig_a}&data={mig_b}")).is_err(),
        "Duplicate distinct data= payloads MUST fail lossless parse (`F631`)"
    );
}

#[test]
fn r46_1password_duplicate_hosts_invalid_url_warning_and_cxf_security_and_scaling() {
    let reg = MigrationRegistry::default();

    // (1) `F794`: Duplicate host/endpoint fields in `.1pux` (Database + Server) and `op` CLI
    //     (API Credential + Database) MUST pass through host/endpoint display & preservation
    //     rules instead of falling back as raw plaintext credentials/queries, and standalone
    //     URL custom fields with embedded userinfo MUST become protected `"password"` fields.
    let pux = r#"{
      "accounts": [{
        "vaults": [{
          "attrs": {"name": "Infra"},
          "items": [
            {
              "uuid": "db-r46",
              "categoryUuid": "102",
              "overview": {"title": "Prod DB R46"},
              "details": {
                "sections": [{
                  "title": "Conn",
                  "fields": [
                    {"id": "host", "title": "host", "value": {"string": "db.example"}},
                    {"id": "hostname", "title": "Secondary Hostname", "value": {"string": "https://alice:dbPw46@other.example/?token=t46"}}
                  ]
                }]
              }
            },
            {
              "uuid": "srv-r46",
              "categoryUuid": "110",
              "overview": {"title": "Prod Server R46"},
              "details": {
                "sections": [{
                  "title": "Hosts",
                  "fields": [
                    {"id": "host", "title": "host", "value": {"string": "srv.example"}},
                    {"id": "hostname", "title": "Backup Hostname", "value": {"string": "https://u:srvPw46@srv2.example/?k=v46"}},
                    {"id": "jump_host", "title": "Jump Host", "value": {"string": "ops:jumpPw46@bastion.example:22?x=1"}},
                    {"id": "portal", "title": "Admin Portal", "value": {"url": "https://bob:urlPw46@portal.example/"}}
                  ]
                }]
              }
            }
          ]
        }]
      }]
    }"#;
    let pux_prev = reg.parse_for_provider("onepassword", "r46.1pux.json", pux.as_bytes()).unwrap();
    let db46 = pux_prev.items.iter().find(|i| i.title == "Prod DB R46").unwrap();
    assert_eq!(db46.dev_meta.host, "db.example");
    let db_fields: Vec<&MigratedExtraField> = db46.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(
        db_fields.iter().any(|f| f.label == "Secondary Hostname" && f.value == "https://other.example/"),
        "Duplicate 1PUX database host fallback MUST strip userinfo and query (`F794`): {db_fields:?}"
    );
    assert!(
        !db_fields.iter().any(|f| f.field_type != "password" && (f.value.contains("dbPw46") || f.value.contains("token=t46"))),
        "Duplicate 1PUX database host MUST NOT leak password or token in plaintext (`F794`): {db_fields:?}"
    );
    assert!(
        db_fields.iter().any(|f| f.field_type == "password" && f.label == "URL Credentials" && f.value == "https://alice:dbPw46@other.example/?token=t46"),
        "Original duplicate 1PUX database host MUST be preserved protected (`F794`): {db_fields:?}"
    );

    let srv46 = pux_prev.items.iter().find(|i| i.title == "Prod Server R46").unwrap();
    assert_eq!(srv46.dev_meta.host, "srv.example");
    assert_eq!(srv46.dev_meta.jump_host, "ops@bastion.example:22");
    let srv_fields: Vec<&MigratedExtraField> = srv46.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(srv_fields.iter().any(|f| f.label == "Backup Hostname" && f.value == "https://srv2.example/"));
    assert!(srv_fields.iter().any(|f| f.label == "Admin Portal" && f.field_type == "password" && f.value == "https://bob:urlPw46@portal.example/"));
    assert!(
        !srv_fields.iter().any(|f| f.field_type != "password" && (f.value.contains("srvPw46") || f.value.contains("jumpPw46") || f.value.contains("urlPw46"))),
        "Server fallback & custom URL secrets MUST NEVER appear in plaintext (`F794`): {srv_fields:?}"
    );

    let op_doc = r#"{
      "id": "op-api-r46",
      "title": "OP API R46",
      "category": "API_CREDENTIAL",
      "vault": {"name": "Dev"},
      "fields": [
        {"id": "endpoint", "label": "Endpoint", "type": "STRING", "value": "https://api1.example/v1"},
        {"id": "hostname", "label": "Fallback Endpoint", "type": "STRING", "value": "https://key:opPw46@api2.example/v2?region=eu"},
        {"id": "docs", "label": "Docs Link", "type": "URL", "value": "https://user:docPw46@docs.example/"}
      ]
    }"#;
    let op_seq = format!("\u{1E}{op_doc}");
    let op_prev = reg.parse_for_provider("onepassword", "op.json", op_seq.as_bytes()).unwrap();
    let op_api = op_prev.items.iter().find(|i| i.title == "OP API R46").unwrap();
    assert_eq!(op_api.dev_meta.endpoint, "https://api1.example/v1");
    let op_fields: Vec<&MigratedExtraField> = op_api.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(op_fields.iter().any(|f| f.label == "Fallback Endpoint" && f.value == "https://api2.example/v2?region=eu"));
    assert!(op_fields.iter().any(|f| f.field_type == "password" && f.label == "URL Credentials" && f.value == "https://key:opPw46@api2.example/v2?region=eu"));
    assert!(op_fields.iter().any(|f| f.label == "Docs Link" && f.field_type == "password" && f.value == "https://user:docPw46@docs.example/"));
    assert!(!op_fields.iter().any(|f| f.field_type != "password" && (f.value.contains("opPw46") || f.value.contains("docPw46"))));

    // (2) `F800`: 1Password CSV with an unparseable URL (`//vault.example/reset/abc`) MUST keep
    //     it in protected `Original URL` AND emit `invalid_url_scope` warning to block auto-shred.
    let csv_bad_url = "Title,Website,Username,Password\nPortal46,https://ok.example/;//vault.example/reset/abc,alice,pw46\n";
    let csv_prev = reg.parse_for_provider("onepassword", "r46.csv", csv_bad_url.as_bytes()).unwrap();
    assert_eq!(csv_prev.items[0].domains, vec!["ok.example"]);
    assert!(csv_prev.items[0].sections.iter().flat_map(|s| &s.fields).any(|f| {
        f.field_type == "password" && f.label == "Original URL" && f.value == "//vault.example/reset/abc"
    }));
    assert!(
        csv_prev.summary.warnings.iter().any(|w| w.contains("invalid_url_scope")),
        "1Password CSV invalid URL MUST emit invalid_url_scope warning to block auto-shred (`F800`): {:?}",
        csv_prev.summary.warnings
    );

    // (3) `F795`, `F796`, `F797`, `F798`, `F799`: CXF security & passkey attribution fixes.
    let pk_a_bob = keyfold_crypto::create_passkey_credential("a46.example", true).unwrap();
    let pk_a_carol = keyfold_crypto::create_passkey_credential("a46.example", true).unwrap();
    let pk_b_bob = keyfold_crypto::create_passkey_credential("b46.example", true).unwrap();
    let pk_wrap = keyfold_crypto::create_passkey_credential("wrap46.example", true).unwrap();
    let server_meta_id = base64url_encode(b"keyfold.meta.server");
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r46",
            "fullName": "R46Vault",
            "items": [
              {{
                "id": "wrapped-url-46",
                "title": "Wrapped Inner URL",
                "scope": {{"urls": ["https://wrapurl46.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "u", "password": "p"}},
                  {{
                    "type": "custom-fields",
                    "label": "Links",
                    "fields": [
                      {{"label": "Admin", "value": {{"fieldType": "url", "value": "https://alice:innerPw46@x.example/"}}}},
                      {{"label": "Portal", "fieldType": "string", "value": {{"fieldType": "url", "value": "https://bob:innerPw46b@y.example/"}}}},
                      {{"label": "Public", "value": {{"fieldType": "url", "value": "https://public.example/"}}}}
                    ]
                  }}
                ]
              }},
              {{
                "id": "multi-pk-carol-46",
                "title": "Alice Bob Carol Split",
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a46.example"], "username": "Alice", "password": "pwA"}},
                  {{"type": "basic-auth", "urls": ["https://a46.example", "https://b46.example"], "username": "Bob", "password": "pwB"}},
                  {{"type": "passkey", "credentialId": "{cid_ab}", "rpId": "a46.example", "userName": "Bob", "userHandle": "Ym9i", "key": "{key_ab}"}},
                  {{"type": "passkey", "credentialId": "{cid_ac}", "rpId": "a46.example", "userName": "Carol", "userHandle": "Y2Fyb2w", "key": "{key_ac}"}}
                ]
              }},
              {{
                "id": "dup-bob-46",
                "title": "Two Bobs Ambiguous",
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a46.example"], "username": "Alice", "password": "pwA"}},
                  {{"type": "basic-auth", "urls": ["https://b46.example"], "username": "Bob", "password": "pwB1"}},
                  {{"type": "basic-auth", "urls": ["https://c46.example"], "username": "Bob", "password": "pwB2"}},
                  {{"type": "passkey", "credentialId": "{cid_bb}", "rpId": "b46.example", "userName": "Bob", "userHandle": "Ym9i", "key": "{key_bb}"}},
                  {{"type": "totp", "username": "Bob", "secret": "JBSWY3DPEHPK3PXP"}}
                ]
              }},
              {{
                "id": "wrap-pk-pem-46",
                "title": "Wrapped Passkey Sibling PEM",
                "scope": {{"urls": ["https://wrap46.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{
                    "passkey": {{
                      "_0": {{"credentialId": "{cid_w}", "rpId": "wrap46.example", "userName": "alice", "userHandle": "YWxpY2U", "key": "{key_w}"}},
                      "recoveryCode": "must-not-leak-wrap-pk",
                      "backup": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----"
                    }}
                  }}
                ]
              }},
              {{
                "id": "cf-passkey-rollback-46",
                "title": "CustomFields Passkey Server Rollback",
                "scope": {{"urls": ["https://login46.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{
                    "customFields": {{
                      "_0": {{
                        "id": "{server_meta_id}",
                        "label": "Passkey",
                        "fields": [
                          {{"label": "Private Key", "fieldType": "concealed-string", "value": "opaque-key"}}
                        ]
                      }},
                      "recoveryCode": "must-rollback-cf-46"
                    }}
                  }}
                ]
              }}
            ]
          }}]
        }}"#,
        cid_ab = base64url_encode(&pk_a_bob.credential_id),
        key_ab = base64url_encode(pk_a_bob.private_key_pkcs8.as_der()),
        cid_ac = base64url_encode(&pk_a_carol.credential_id),
        key_ac = base64url_encode(pk_a_carol.private_key_pkcs8.as_der()),
        cid_bb = base64url_encode(&pk_b_bob.credential_id),
        key_bb = base64url_encode(pk_b_bob.private_key_pkcs8.as_der()),
        cid_w = base64url_encode(&pk_wrap.credential_id),
        key_w = base64url_encode(pk_wrap.private_key_pkcs8.as_der()),
    );
    let cxf_prev = reg.parse_for_provider("cxf", "r46.cxf", cxf.as_bytes()).unwrap();

    // F795: Wrapped inner `fieldType: "url"` with userinfo MUST become `"password"`.
    let wurl = cxf_prev.items.iter().find(|i| i.title == "Wrapped Inner URL").unwrap();
    let wurl_fields: Vec<&MigratedExtraField> = wurl.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(wurl_fields.iter().any(|f| f.label == "Admin" && f.field_type == "password"));
    assert!(wurl_fields.iter().any(|f| f.label == "Portal" && f.field_type == "password"));
    assert!(wurl_fields.iter().any(|f| f.label == "Public" && f.field_type == "url"));

    // F796 + B2: Alice stays primary with 0 passkeys (both Bob & Carol passkeys on a46.example split out).
    let alice_abc = cxf_prev.items.iter().find(|i| i.source_id == "multi-pk-carol-46").unwrap();
    assert_eq!(alice_abc.username, "Alice");
    assert!(alice_abc.passkeys.is_empty(), "Other users' passkeys MUST NOT attach to primary Alice (`F796`): {:?}", alice_abc.passkeys);
    let bob_abc = cxf_prev.items.iter().find(|i| i.source_id == "multi-pk-carol-46:a46.example:Bob").unwrap();
    assert_eq!(bob_abc.passkeys.len(), 1);
    let carol_abc = cxf_prev.items.iter().find(|i| i.source_id == "multi-pk-carol-46:a46.example:Carol").unwrap();
    assert_eq!(carol_abc.passkeys.len(), 1);
    assert_eq!(carol_abc.passkeys[0].user_name, "Carol");

    // F797 + B2: Primary keeps TOTP & additional basic-auth fields; unrelated `b46.example` passkey splits out.
    let dup_primary = cxf_prev.items.iter().find(|i| i.source_id == "dup-bob-46").unwrap();
    assert!(dup_primary.totp_secret.contains("secret=JBSWY3DPEHPK3PXP"));
    assert!(dup_primary.passkeys.is_empty());
    let dup_bob_pk = cxf_prev.items.iter().find(|i| i.source_id == "dup-bob-46:b46.example:Bob").unwrap();
    assert_eq!(dup_bob_pk.passkeys.len(), 1);

    // F798: Wrapped passkey with sibling PEM private key beside `_0` MUST be refused whole.
    let wrap_pk_it = cxf_prev.items.iter().find(|i| i.source_id == "wrap-pk-pem-46").unwrap();
    assert!(wrap_pk_it.passkeys.is_empty(), "Wrapped passkey with sibling PEM MUST be refused whole (`F798`)");
    assert!(wrap_pk_it.source_had_passkeys);
    assert!(!wrap_pk_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.contains("must-not-leak-wrap-pk")));
    assert!(cxf_prev.summary.warnings.iter().any(|w| w.contains("private_key_outside_key_member")));

    // F799: Passkey-shaped custom-fields with `keyfold.meta.server` + opaque key + wrapper sibling
    // MUST NOT flip item_kind to server and MUST roll back wrapper recoveryCode!
    let cf_rb_it = cxf_prev.items.iter().find(|i| i.source_id == "cf-passkey-rollback-46").unwrap();
    assert_eq!(cf_rb_it.item_kind, "login", "Refused passkey-like custom-fields MUST NOT flip kind to server (`F799`)");
    assert!(cf_rb_it.source_had_passkeys);
    assert!(
        !cf_rb_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.contains("must-rollback-cf-46")),
        "Refused custom-fields MUST roll back wrapper sibling fields (`F799`)"
    );

    // (4) `F802`: Linear-time TOTP attribution across 600 split-off accounts + 600 TOTP codes
    //     plus multi-TOTP ordering on one split-off account.
    let mut f802_creds = String::from(r#"{"type":"basic-auth","urls":["https://main802.example"],"username":"owner","password":"p0"}"#);
    for i in 0..600 {
        f802_creds.push_str(&format!(
            r#",{{"type":"basic-auth","urls":["https://u{i}.s802.example"],"username":"user{i}","password":"pw{i}"}}"#
        ));
    }
    for i in 0..600 {
        f802_creds.push_str(&format!(
            r#",{{"type":"totp","username":"user{i}","secret":"JBSWY3DPEHPK3PXP","issuer":"Svc{i}"}}"#
        ));
    }
    // Second TOTP for user0 to verify multi-TOTP field partitioning preserves order.
    f802_creds.push_str(r#",{"type":"totp","username":"user0","secret":"KRUGS4ZANFZSAYJA","issuer":"Svc0B"}"#);
    let f802_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[{{"id":"i802","title":"Scale802","credentials":[{f802_creds}]}}]}}]}}"#
    );
    let f802_prev = reg.parse_for_provider("cxf", "f802.cxf", f802_cxf.as_bytes()).unwrap();
    // B2: 600 extra `basic-auth` + 601 TOTP codes stay on 1 item in linear time without splitting.
    assert_eq!(f802_prev.items.len(), 1);
    let f802_otps: Vec<&str> = f802_prev.items[0]
        .sections
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.field_type == "otp")
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(f802_otps.len(), 601);
    assert!(f802_otps.iter().any(|v| v.contains("Svc599")));

    // (5) `F804`: Long passkey username + thousands of query URLs for that isolated passkey
    //     account dispatches via compact account index without cloning the username per URL.
    let pk_804a = keyfold_crypto::create_passkey_credential("a804.example", true).unwrap();
    let pk_804b = keyfold_crypto::create_passkey_credential("b804.example", true).unwrap();
    let long_user = "B".repeat(128 * 1024);
    let mut urls_804 = vec![String::from("\"https://a804.example/\"")];
    for i in 0..1000 {
        urls_804.push(format!("\"https://b804.example/p?q={i}\""));
    }
    let f804_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[{{
            "id":"i804","title":"Scale804",
            "scope":{{"urls":[{urls}]}},
            "credentials":[
                {{"type":"passkey","credentialId":"{ca}","rpId":"a804.example","userName":"alice","userHandle":"YQ","key":"{ka}"}},
                {{"type":"passkey","credentialId":"{cb}","rpId":"b804.example","userName":"{long_user}","userHandle":"Yg","key":"{kb}"}}
            ]
        }}]}}]}}"#,
        urls = urls_804.join(","),
        ca = base64url_encode(&pk_804a.credential_id),
        ka = base64url_encode(pk_804a.private_key_pkcs8.as_der()),
        cb = base64url_encode(&pk_804b.credential_id),
        kb = base64url_encode(pk_804b.private_key_pkcs8.as_der()),
    );
    let f804_prev = reg.parse_for_provider("cxf", "f804.cxf", f804_cxf.as_bytes()).unwrap();
    let a804_it = f804_prev.items.iter().find(|i| i.passkeys.iter().any(|p| p.rp_id == "a804.example")).unwrap();
    assert_eq!(a804_it.sections.iter().flat_map(|s| &s.fields).filter(|f| f.label == "Original URL").count(), 0);
    let b804_it = f804_prev.items.iter().find(|i| i.passkeys.iter().any(|p| p.rp_id == "b804.example")).unwrap();
    let b804_orig_count = b804_it.sections.iter().flat_map(|s| &s.fields).filter(|f| f.label == "Original URL").count();
    assert_eq!(b804_orig_count, 1000, "All 1,000 query URLs MUST attach to isolated passkey B via compact index (`F804`)");

    // (6) `F805`: Pure-passkey item with 300 distinct RPs and 1,500 non-matching declared URLs
    //     plus 2 matching subdomain scopes resolves via reverse index without RP x domain scanning.
    let mut urls_805 = vec![
        String::from("\"https://login.rp0.f805.example\""),
        String::from("\"https://app.rp0.f805.example\""),
    ];
    for i in 0..1500 {
        urls_805.push(format!("\"https://nomatch{i}.other805.example\""));
    }
    let pk_template = keyfold_crypto::create_passkey_credential("rp0.f805.example", true).unwrap();
    let tmpl_key = base64url_encode(pk_template.private_key_pkcs8.as_der());
    let mut creds_805 = Vec::with_capacity(300);
    for i in 0..300 {
        let mut cid = vec![0u8; 16];
        cid[0] = (i & 0xff) as u8;
        cid[1] = ((i >> 8) & 0xff) as u8;
        creds_805.push(format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"rp{i}.f805.example","userName":"u{i}","userHandle":"dQ","key":"{tmpl_key}"}}"#,
            base64url_encode(&cid)
        ));
    }
    let f805_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[{{
            "id":"i805","title":"Scale805",
            "scope":{{"urls":[{urls}]}},
            "credentials":[{creds}]
        }}]}}]}}"#,
        urls = urls_805.join(","),
        creds = creds_805.join(","),
    );
    let f805_prev = reg.parse_for_provider("cxf", "f805.cxf", f805_cxf.as_bytes()).unwrap();
    let rp0_it = f805_prev.items.iter().find(|i| i.passkeys.iter().any(|p| p.rp_id == "rp0.f805.example")).unwrap();
    assert_eq!(
        rp0_it.domains,
        vec!["login.rp0.f805.example", "app.rp0.f805.example"],
        "Reverse-indexed RP scope matching MUST preserve exact subdomain order (`F805`)"
    );
}

#[test]
fn r47_host_ownership_account_uniqueness_sanitization_refusal_and_scaling() {
    let reg = MigrationRegistry::default();
    let db_meta_id = base64url_encode(b"keyfold.meta.database");
    let srv_meta_id = base64url_encode(b"keyfold.meta.server");
    let pk_b_db = keyfold_crypto::create_passkey_credential("b.db47.example", true).unwrap();
    let pk_b_unsplit = keyfold_crypto::create_passkey_credential("b47.example", true).unwrap();

    // (1) `F806`, `F807`, `F808`, `F810`, `F811`: CXF regressions.
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r47",
            "fullName": "R47Vault",
            "items": [
              {{
                "id": "db-host-owner-47",
                "title": "DB Host Ownership",
                "scope": {{"urls": ["https://b.db47.example:5432", "https://a.db47.example:6432"]}},
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a.db47.example"], "username": "alice", "password": "pwA"}},
                  {{"type": "basic-auth", "urls": ["https://b.db47.example"], "username": "bob", "password": "pwB"}},
                  {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                    {{"label": "databaseName", "fieldType": "string", "value": "orders"}}
                  ]}}
                ]
              }},
              {{
                "id": "db-host-owner-pk-47",
                "title": "DB Host Ownership With Passkey",
                "scope": {{"urls": ["https://b.db47.example:5432", "https://a.db47.example:6432"]}},
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a.db47.example"], "username": "alice", "password": "pwA"}},
                  {{"type": "passkey", "credentialId": "{cid_db}", "rpId": "b.db47.example", "userName": "bob", "userHandle": "Ym9i", "key": "{key_db}"}},
                  {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                    {{"label": "databaseName", "fieldType": "string", "value": "orders2"}}
                  ]}}
                ]
              }},
              {{
                "id": "unsplit-bob-47",
                "title": "Unsplit Plus Split Bob",
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a47.example"], "username": "Alice", "password": "pwA"}},
                  {{"type": "basic-auth", "urls": ["https://a47.example"], "username": "Bob", "password": "pwBobA"}},
                  {{"type": "basic-auth", "urls": ["https://b47.example"], "username": "Bob", "password": "pwBobB"}},
                  {{"type": "totp", "username": "Bob", "secret": "JBSWY3DPEHPK3PXP"}},
                  {{"type": "passkey", "credentialId": "{cid_ub}", "rpId": "b47.example", "userName": "Bob", "userHandle": "Ym9i", "key": "{key_ub}"}}
                ]
              }},
              {{
                "id": "email-host-fallback-47",
                "title": "Plaintext Email Tel Host Fallback",
                "credentials": [
                  {{"type": "custom-fields", "id": "{srv_meta_id}", "label": "Keyfold Server", "fields": [
                    {{"label": "host", "fieldType": "string", "value": "srv1.example"}},
                    {{"label": "host", "fieldType": "email", "value": "alice:emailPw47@db2.example"}},
                    {{"label": "jumpHost", "fieldType": "string", "value": "ops@jump1.example:22"}},
                    {{"label": "jumpHost", "fieldType": "tel", "value": "ops:telPw47@jump2.example:22?k=1"}}
                  ]}}
                ]
              }},
              {{
                "id": "unknown-wrap-pk-47",
                "title": "Unknown Wrapped Passkey",
                "scope": {{"urls": ["https://unk47.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{
                    "vendorBlob": {{
                      "_0": {{"note": "must-not-import-unk47"}},
                      "passkeyMeta": {{"rpId": "unk47.example"}},
                      "backup": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----"
                    }}
                  }}
                ]
              }},
              {{
                "id": "invalid-totp-rollback-47",
                "title": "Invalid TOTP Wrapper Rollback",
                "credentials": [
                  {{
                    "totp": {{
                      "_0": {{"secret": "!bad-base32!"}},
                      "recoveryCode": "must-rollback-totp47-bad"
                    }}
                  }},
                  {{
                    "totp": {{
                      "_0": {{"secret": ""}},
                      "recoveryCode": "must-rollback-totp47-empty"
                    }}
                  }},
                  {{
                    "totp": {{
                      "_0": {{"secret": "JBSWY3DPEHPK3PXP", "period": 0}},
                      "recoveryCode": "must-rollback-totp47-period"
                    }}
                  }}
                ]
              }}
            ]
          }}]
        }}"#,
        cid_db = base64url_encode(&pk_b_db.credential_id),
        key_db = base64url_encode(pk_b_db.private_key_pkcs8.as_der()),
        cid_ub = base64url_encode(&pk_b_unsplit.credential_id),
        key_ub = base64url_encode(pk_b_unsplit.private_key_pkcs8.as_der()),
    );
    let prev = reg.parse_for_provider("cxf", "r47.cxf", cxf.as_bytes()).unwrap();

    // F806 + B2: Passkey-bearing DB item skips isolated passkey's `b.db47.example` and picks Alice's
    // `a.db47.example:6432`; multi-basic-auth DB item stays 1 Database keeping both endpoints.
    let db1 = prev.items.iter().find(|i| i.source_id == "db-host-owner-47").unwrap();
    assert_eq!(db1.item_kind, "database");
    assert_eq!((db1.dev_meta.host.as_str(), db1.dev_meta.port.as_str()), ("b.db47.example", "5432"));
    assert!(db1.sections.iter().flat_map(|s| &s.fields).any(|f| f.label == "Database URL" && f.value.contains("a.db47.example")));
    let db2 = prev.items.iter().find(|i| i.source_id == "db-host-owner-pk-47").unwrap();
    assert_eq!(db2.item_kind, "database");
    assert_eq!((db2.dev_meta.host.as_str(), db2.dev_meta.port.as_str()), ("a.db47.example", "6432"));

    // F807 + B2: Primary keeps TOTP & additional basic-auth fields; unrelated `b47.example` passkey splits out.
    let ub_primary = prev.items.iter().find(|i| i.source_id == "unsplit-bob-47").unwrap();
    assert!(ub_primary.totp_secret.contains("secret=JBSWY3DPEHPK3PXP"));
    assert!(ub_primary.passkeys.is_empty());
    let ub_pk_bob = prev.items.iter().find(|i| i.source_id == "unsplit-bob-47:b47.example:Bob").unwrap();
    assert_eq!(ub_pk_bob.passkeys.len(), 1);

    // F808: Fallback `host`/`jumpHost` typed as `email`/`tel` MUST be sanitized and original kept protected!
    let eh = prev.items.iter().find(|i| i.source_id == "email-host-fallback-47").unwrap();
    let eh_fields: Vec<&MigratedExtraField> = eh.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(eh_fields.iter().any(|f| f.field_type == "email" && f.value == "db2.example"));
    assert!(eh_fields.iter().any(|f| f.field_type == "tel" && f.value == "ops@jump2.example:22"));
    assert!(!eh_fields.iter().any(|f| f.field_type != "password" && (f.value.contains("emailPw47") || f.value.contains("telPw47"))));
    assert!(eh_fields.iter().any(|f| f.field_type == "password" && f.value == "alice:emailPw47@db2.example"));
    assert!(eh_fields.iter().any(|f| f.field_type == "password" && f.value == "ops:telPw47@jump2.example:22?k=1"));

    // F810: Unknown Swift-wrapped credential carrying passkey marker + PEM beside `_0` refused whole!
    let unk = prev.items.iter().find(|i| i.source_id == "unknown-wrap-pk-47").unwrap();
    assert!(unk.source_had_passkeys);
    assert!(!unk.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.contains("must-not-import-unk47")));

    // F811: Refused invalid/empty/zero-period TOTP credentials roll back wrapper recovery codes (no stray item!).
    assert!(
        !prev.items.iter().any(|i| i.source_id == "invalid-totp-rollback-47"),
        "Item containing only refused TOTP credentials MUST NOT emit stray item from wrapper fields (`F811`)"
    );
    let serialized = prev.to_json_string();
    assert!(!serialized.contains("must-rollback-totp47-"));

    // (2) `F809`: 1Password independent jump_host routing (localized label + jump-before-host + duplicate jump).
    let pux_jump = r#"{
      "accounts": [{
        "vaults": [{
          "attrs": {"name": "Infra"},
          "items": [
            {
              "uuid": "srv-zh-jump-47",
              "categoryUuid": "110",
              "overview": {"title": "ZH Jump Server"},
              "details": {
                "sections": [{
                  "title": "SSH",
                  "fields": [
                    {"id": "jump_host", "title": "跳板机", "value": {"string": "ops:zhJumpPw47@bastion1.example:22?k=1"}},
                    {"id": "host", "title": "主机", "value": {"string": "app.example"}},
                    {"id": "bastion", "title": "Backup Jump Host", "value": {"string": "ops:zhJumpPw47b@bastion2.example:22"}}
                  ]
                }]
              }
            }
          ]
        }]
      }]
    }"#;
    let pux_prev = reg.parse_for_provider("onepassword", "jump47.1pux.json", pux_jump.as_bytes()).unwrap();
    let srv_zh = &pux_prev.items[0];
    assert_eq!(srv_zh.dev_meta.host, "app.example", "Jump Host before Host MUST NOT occupy dev_meta.host (`F809`)");
    assert_eq!(srv_zh.dev_meta.jump_host, "ops@bastion1.example:22", "Localized id=jump_host MUST route & sanitize (`F809`)");
    let zh_fields: Vec<&MigratedExtraField> = srv_zh.sections.iter().flat_map(|s| &s.fields).collect();
    assert!(zh_fields.iter().any(|f| f.label == "Backup Jump Host" && f.value == "ops@bastion2.example:22"));
    assert!(!zh_fields.iter().any(|f| f.field_type != "password" && f.value.contains("zhJumpPw47")));
    assert!(zh_fields.iter().any(|f| f.field_type == "password" && f.value == "ops:zhJumpPw47@bastion1.example:22?k=1"));
    assert!(zh_fields.iter().any(|f| f.field_type == "password" && f.value == "ops:zhJumpPw47b@bastion2.example:22"));

    // (3) `F814` & `F815`: Mixed login item + pure-passkey item with 2,000 deep unrelated domains
    //     plus bidirectional subdomain/parent matching stays fast with zero wasted suffix maps.
    let pk_tmpl = keyfold_crypto::create_passkey_credential("match.f814.example", true).unwrap();
    let key_tmpl = base64url_encode(pk_tmpl.private_key_pkcs8.as_der());
    let mut deep_urls = vec![
        String::from("\"https://f814.example\""),
        String::from("\"https://sub.parent814.example\""),
    ];
    for i in 0..2000 {
        deep_urls.push(format!(
            "\"https://a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s.t.u{i}.unmatched814.example\""
        ));
    }
    let mut mixed_creds = vec![
        String::from(r#"{"type":"basic-auth","username":"alice","password":"pw"}"#),
        // Subdomain RP on parent site (`f814.example`) + parent RP on subdomain site (`sub.parent814.example`)
        format!(r#"{{"type":"passkey","credentialId":"{}","rpId":"login.f814.example","userName":"alice","userHandle":"YQ","key":"{key_tmpl}"}}"#, base64url_encode(b"cid-sub-814-0001")),
        format!(r#"{{"type":"passkey","credentialId":"{}","rpId":"parent814.example","userName":"alice","userHandle":"YQ","key":"{key_tmpl}"}}"#, base64url_encode(b"cid-par-814-0002")),
    ];
    for i in 0..300 {
        let mut cid = vec![0u8; 16];
        cid[0] = (i & 0xff) as u8;
        cid[1] = ((i >> 8) & 0xff) as u8;
        cid[15] = 0x81;
        mixed_creds.push(format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"other{i}.f814.example","userName":"u{i}","userHandle":"dQ","key":"{key_tmpl}"}}"#,
            base64url_encode(&cid)
        ));
    }
    let f814_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[
            {{"id":"i814","title":"Mixed814","scope":{{"urls":[{urls}]}},"credentials":[{creds}]}},
            {{"id":"i815","title":"Pure815","scope":{{"urls":[{urls}]}},"credentials":[
                {{"type":"passkey","credentialId":"{c1}","rpId":"only1.f815.example","userName":"u1","userHandle":"dQ","key":"{key_tmpl}"}},
                {{"type":"passkey","credentialId":"{c2}","rpId":"only2.f815.example","userName":"u2","userHandle":"dQ","key":"{key_tmpl}"}}
            ]}}
        ]}}]}}"#,
        urls = deep_urls.join(","),
        creds = mixed_creds.join(","),
        c1 = base64url_encode(b"cid-f815-only-01"),
        c2 = base64url_encode(b"cid-f815-only-02"),
    );
    let f814_prev = reg.parse_for_provider("cxf", "f814.cxf", f814_cxf.as_bytes()).unwrap();
    let mixed_primary = f814_prev.items.iter().find(|i| i.source_id == "i814").unwrap();
    assert_eq!(
        mixed_primary.passkeys.len(),
        2,
        "Bidirectional PSL matching MUST attach both subdomain-RP and parent-RP passkeys (`F814`)"
    );

    // (4) `F816`: 1,500 distinct passkeys + 1 duplicate credential ID with conflicting private key
    //     deduplicates via O(P log P) index and preserves conflict warning + both versions.
    let pk_alt = keyfold_crypto::create_passkey_credential("dup.f816.example", true).unwrap();
    let key_alt = base64url_encode(pk_alt.private_key_pkcs8.as_der());
    let mut creds_816 = Vec::with_capacity(1501);
    for i in 0..1500u32 {
        let mut cid = vec![0u8; 16];
        cid[0] = (i & 0xff) as u8;
        cid[1] = ((i >> 8) & 0xff) as u8;
        cid[15] = 0x16;
        creds_816.push(format!(
            r#"{{"type":"passkey","credentialId":"{}","rpId":"dup.f816.example","userName":"alice","userHandle":"YQ","key":"{key_tmpl}"}}"#,
            base64url_encode(&cid)
        ));
    }
    let mut cid0 = vec![0u8; 16];
    cid0[15] = 0x16;
    creds_816.push(format!(
        r#"{{"type":"passkey","credentialId":"{}","rpId":"dup.f816.example","userName":"alice","userHandle":"YQ","key":"{key_alt}"}}"#,
        base64url_encode(&cid0)
    ));
    let f816_cxf = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","fullName":"V","items":[{{"id":"i816","title":"ManyPK816","credentials":[{creds}]}}]}}]}}"#,
        creds = creds_816.join(","),
    );
    let f816_prev = reg.parse_for_provider("cxf", "f816.cxf", f816_cxf.as_bytes()).unwrap();
    assert_eq!(f816_prev.items[0].passkeys.len(), 1501);
    assert!(f816_prev.summary.warnings.iter().any(|w| w.contains("duplicate_passkey_key_conflict")));
}

#[test]
fn r48_concealed_jump_pw_malformed_refusal_multi_totp_attribution_labels_and_unnamed_passkey() {
    let reg = MigrationRegistry::default();

    // (1) `F818` & `F828`: 1Password concealed Chinese jump-host password stays protected (never
    //     enters `dev_meta.jump_host`), and additional single OTP field preserves its custom label.
    let pux = r#"{
      "accounts": [{
        "vaults": [{
          "attrs": {"name": "Ops"},
          "items": [
            {
              "uuid": "srv-jump-pw-48",
              "categoryUuid": "110",
              "overview": {"title": "Jump PW Server"},
              "details": {
                "sections": [{
                  "title": "SSH",
                  "fields": [
                    {"id": "f1", "title": "跳板机密码", "value": {"concealed": "SuperSecretJumpPw48!"}},
                    {"id": "f2", "title": "跳板机用户名", "value": {"string": "bastion-admin"}},
                    {"id": "password", "title": "Host Password", "value": {"concealed": "HostPw48!"}},
                    {"id": "host", "title": "主机", "value": {"string": "app48.example"}}
                  ]
                }]
              }
            },
            {
              "uuid": "otp-lbl-48",
              "categoryUuid": "001",
              "overview": {"title": "Multi OTP Login", "url": "https://otp48.example"},
              "details": {
                "loginFields": [
                  {"designation": "username", "value": "alice"},
                  {"designation": "password", "value": "pw48"}
                ],
                "sections": [{
                  "title": "2FA",
                  "fields": [
                    {"id": "o1", "title": "one-time password", "value": {"totp": "otpauth://totp/Primary:alice?secret=JBSWY3DPEHPK3PXP"}},
                    {"id": "o2", "title": "管理员备用", "value": {"totp": "otpauth://totp/Acme:alice?secret=KRUGS4ZANFZSAYJA"}}
                  ]
                }]
              }
            }
          ]
        }]
      }]
    }"#;
    let pux_prev = reg.parse_for_provider("onepassword", "r48.1pux.json", pux.as_bytes()).unwrap();
    let srv48 = pux_prev.items.iter().find(|i| i.title == "Jump PW Server").unwrap();
    assert!(srv48.dev_meta.jump_host.is_empty(), "Concealed 跳板机密码 / 跳板机用户名 MUST NOT enter plaintext dev_meta.jump_host (`F818`)");
    assert_eq!(srv48.dev_meta.host, "app48.example");
    assert_eq!(srv48.password, "HostPw48!", "Concealed `Host Password` MUST still route to server password slot");
    assert!(
        srv48.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "SuperSecretJumpPw48!"),
        "Concealed 跳板机密码 MUST remain protected password custom field (`F818`)"
    );
    let otp48 = pux_prev.items.iter().find(|i| i.title == "Multi OTP Login").unwrap();
    assert!(
        otp48.sections.iter().flat_map(|s| &s.fields).any(|f| {
            f.field_type == "otp" && f.label == "管理员备用" && f.value.contains("Acme:alice")
        }),
        "Additional single 1Password OTP MUST keep custom label `管理员备用` (`F828`): {:?}",
        otp48.sections
    );

    // (2) `F819`, `F820`, `F821`, `F823`, `F824`, `F825`, `F826`, `F827`: CXF regressions.
    let pk_u1 = keyfold_crypto::create_passkey_credential("anon48.example", true).unwrap();
    let pk_u2 = keyfold_crypto::create_passkey_credential("anon48.example", true).unwrap();
    let pk_anon = keyfold_crypto::create_passkey_credential("anon48.example", true).unwrap();
    let pk_dup = keyfold_crypto::create_passkey_credential("dupdisp48.example", true).unwrap();
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r48",
            "fullName": "R48Vault",
            "items": [
              {{
                "id": "malformed-ba-48",
                "title": "Malformed BasicAuth",
                "scope": {{"urls": ["https://badba48.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "password": ["bad"]}}
                ]
              }},
              {{
                "id": "malformed-note-48",
                "title": "Malformed Note",
                "credentials": [
                  {{
                    "note": {{
                      "_0": {{"content": ["bad"]}},
                      "recoveryCode": "must-rollback-note48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "malformed-genpw-48",
                "title": "Malformed GenPw",
                "credentials": [
                  {{
                    "generatedPassword": {{
                      "_0": {{"password": ["bad"]}},
                      "recoveryCode": "must-rollback-genpw48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "malformed-api-48",
                "title": "Malformed API Key",
                "credentials": [
                  {{
                    "apiKey": {{
                      "_0": {{"key": ["bad"]}},
                      "recoveryCode": "must-rollback-api48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "malformed-ssh-48",
                "title": "Malformed SSH Key",
                "credentials": [
                  {{
                    "sshKey": {{
                      "_0": {{"privateKey": ["bad"]}},
                      "recoveryCode": "must-rollback-ssh48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "malformed-wifi-48",
                "title": "Malformed WiFi",
                "credentials": [
                  {{
                    "wifi": {{
                      "_0": {{"ssid": ["bad"]}},
                      "recoveryCode": "must-rollback-wifi48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "malformed-addr-48",
                "title": "Malformed Address",
                "credentials": [
                  {{
                    "address": {{
                      "_0": {{"streetAddress": ["bad"]}},
                      "recoveryCode": "must-rollback-addr48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "malformed-cf-48",
                "title": "Malformed CustomFields",
                "credentials": [
                  {{
                    "customFields": {{
                      "_0": {{"fields": "not-an-array"}},
                      "recoveryCode": "must-rollback-cf48"
                    }}
                  }}
                ]
              }},
              {{
                "id": "multi-totp-split-48",
                "title": "Multi TOTP Per-Entry User",
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a48.example"], "username": "Alice", "password": "pwA"}},
                  {{"type": "basic-auth", "urls": ["https://b48.example"], "username": "Bob", "password": "pwB"}},
                  {{
                    "type": "totp",
                    "username": "Bob",
                    "secret": "otpauth://totp/SvcA:Alice?secret=JBSWY3DPEHPK3PXP\notpauth://totp/SvcB:Bob?secret=KRUGS4ZANFZSAYJA"
                  }}
                ]
              }},
              {{
                "id": "multi-totp-outer-48",
                "title": "Multi TOTP Outer Digits Per-Entry User",
                "credentials": [
                  {{"type": "basic-auth", "urls": ["https://a48b.example"], "username": "Alice", "password": "pwA"}},
                  {{"type": "basic-auth", "urls": ["https://b48b.example"], "username": "Bob", "password": "pwB"}},
                  {{
                    "type": "totp",
                    "username": "Bob",
                    "digits": 8,
                    "secret": "otpauth://totp/SvcA:Alice?secret=JBSWY3DPEHPK3PXP\notpauth://totp/SvcB:Bob?secret=KRUGS4ZANFZSAYJA"
                  }}
                ]
              }},
              {{
                "id": "anon-pk-primary-48",
                "title": "Password Only Primary With Unnamed Passkey",
                "scope": {{"urls": ["https://anon48.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "password": "onlyPassword48"}},
                  {{"type": "passkey", "credentialId": "{cid_u1}", "rpId": "anon48.example", "userName": "Bob", "userHandle": "Ym9i", "key": "{key_u1}"}},
                  {{"type": "passkey", "credentialId": "{cid_u2}", "rpId": "anon48.example", "userName": "Carol", "userHandle": "Y2Fyb2w", "key": "{key_u2}"}},
                  {{"type": "passkey", "credentialId": "{cid_an}", "rpId": "anon48.example", "userName": "", "userHandle": "YW5vbg", "key": "{key_an}"}}
                ]
              }},
              {{
                "id": "api-userinfo-warn-48",
                "title": "API Userinfo Warning",
                "credentials": [
                  {{"type": "api-key", "key": "sk-48", "url": "https://alice:apiSecret48@api48.example/v1?region=eu"}}
                ]
              }},
              {{
                "id": "dup-pk-disp-48",
                "title": "Duplicate Passkey Mixed Username Display Conflict",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_dp}", "rpId": "dupdisp48.example", "userName": "alice", "userDisplayName": "Display A", "userHandle": "YWxpY2U", "key": "{key_dp}"}},
                  {{"type": "passkey", "credentialId": "{cid_dp}", "rpId": "dupdisp48.example", "userName": "", "userDisplayName": "Display B", "userHandle": "YWxpY2U", "key": "{key_dp}"}}
                ]
              }},
              {{
                "id": "custom-multi-totp-lbl-48",
                "title": "Custom Multi TOTP Label",
                "scope": {{"urls": ["https://ctotp48.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "u", "password": "p"}},
                  {{
                    "type": "custom-fields",
                    "label": "2FA",
                    "fields": [
                      {{
                        "label": "生产环境备用账号",
                        "fieldType": "totp",
                        "value": "otpauth://totp/Svc1:alice?secret=JBSWY3DPEHPK3PXP\notpauth://totp/Svc2:bob?secret=KRUGS4ZANFZSAYJA"
                      }}
                    ]
                  }}
                ]
              }}
            ]
          }}]
        }}"#,
        cid_u1 = base64url_encode(&pk_u1.credential_id),
        key_u1 = base64url_encode(pk_u1.private_key_pkcs8.as_der()),
        cid_u2 = base64url_encode(&pk_u2.credential_id),
        key_u2 = base64url_encode(pk_u2.private_key_pkcs8.as_der()),
        cid_an = base64url_encode(&pk_anon.credential_id),
        key_an = base64url_encode(pk_anon.private_key_pkcs8.as_der()),
        cid_dp = base64url_encode(&pk_dup.credential_id),
        key_dp = base64url_encode(pk_dup.private_key_pkcs8.as_der()),
    );
    let prev = reg.parse_for_provider("cxf", "r48.cxf", cxf.as_bytes()).unwrap();
    let ser = prev.to_json_string();

    // F819, F820, F825 + sibling malformed handlers: Completely unparseable credentials MUST NOT
    // emit placeholder items or leak wrapper recovery codes!
    for sid in [
        "malformed-ba-48",
        "malformed-note-48",
        "malformed-genpw-48",
        "malformed-api-48",
        "malformed-ssh-48",
        "malformed-wifi-48",
        "malformed-addr-48",
        "malformed-cf-48",
    ] {
        assert!(!prev.items.iter().any(|i| i.source_id == sid), "Malformed credential `{sid}` MUST NOT emit placeholder item");
    }
    for leaked in [
        "must-rollback-note48",
        "must-rollback-genpw48",
        "must-rollback-api48",
        "must-rollback-ssh48",
        "must-rollback-wifi48",
        "must-rollback-addr48",
        "must-rollback-cf48",
    ] {
        assert!(!ser.contains(leaked), "Refused credential wrapper field `{leaked}` MUST roll back");
    }

    // F821 + B2: Multi-URI TOTP preserves BOTH codes cleanly on the single primary login item!
    for prefix in ["multi-totp-split-48", "multi-totp-outer-48"] {
        let a_it = prev.items.iter().find(|i| i.source_id == prefix).unwrap();
        assert!(a_it.totp_secret.contains("JBSWY3DPEHPK3PXP"));
        assert!(a_it.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "otp" && f.value.contains("KRUGS4ZANFZSAYJA")));
    }

    // F823: Unnamed passkey stays on password-only primary login even when 2 named passkeys split off!
    let anon_prim = prev.items.iter().find(|i| i.source_id == "anon-pk-primary-48").unwrap();
    assert_eq!(anon_prim.passkeys.len(), 1, "Unnamed passkey MUST stay attached to password-only primary (`F823`)");
    assert_eq!(anon_prim.passkeys[0].credential_id, base64url_encode(&pk_anon.credential_id));

    // F824: CXF `api-key.url` with userinfo MUST emit `url_embedded_userinfo` warning + keep query!
    let api48 = prev.items.iter().find(|i| i.source_id == "api-userinfo-warn-48").unwrap();
    assert_eq!(api48.dev_meta.endpoint, "https://api48.example/v1?region=eu");
    assert!(api48.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "password" && f.value == "https://alice:apiSecret48@api48.example/v1?region=eu"));
    assert!(
        prev.summary.warnings.iter().any(|w| w == "url_embedded_userinfo:API Userinfo Warning"),
        "CXF api-key userinfo URL MUST emit shred-blocking warning (`F824`): {:?}",
        prev.summary.warnings
    );

    // F826: Duplicate passkey where one lacks username and display names conflict MUST warn!
    assert!(
        prev.summary.warnings.iter().any(|w| w.contains("duplicate_passkey_display_name_conflict:dupdisp48.example")),
        "Duplicate passkey mixed-username display conflict MUST warn (`F826`): {:?}",
        prev.summary.warnings
    );

    // F827: Custom multi-OTP field preserves non-generic original field label once!
    let ct48 = prev.items.iter().find(|i| i.source_id == "custom-multi-totp-lbl-48").unwrap();
    let ct_fields: Vec<&MigratedExtraField> = ct48.sections.iter().flat_map(|s| &s.fields).collect();
    assert_eq!(ct_fields.iter().filter(|f| f.field_type == "otp").count(), 2);
    assert!(
        ct_fields.iter().any(|f| f.field_type == "text" && f.value == "生产环境备用账号"),
        "Expanded custom multi-OTP MUST preserve original custom field label (`F827`): {ct_fields:?}"
    );
}

#[test]
fn r49_malformed_secret_refusal_db_type_fallback_passkey_display_export_labels_and_csv_scaling() {
    let reg = MigrationRegistry::default();

    // (1) `F835` & `F843`: 1Password duplicate/concealed Database `Type` keeps verbatim fallback
    //     value, and over-128-char custom label on multi-seed OTP is still preserved whole once.
    let long_otp_label = format!("ProdOpsOtpLabel49-{}", "X".repeat(140));
    let pux = format!(
        r#"{{
          "accounts": [{{
            "vaults": [{{
              "attrs": {{"name": "Ops"}},
              "items": [
                {{
                  "uuid": "db-type-fallback-49",
                  "categoryUuid": "102",
                  "overview": {{"title": "Redis Prod"}},
                  "details": {{
                    "sections": [{{
                      "title": "Conn",
                      "fields": [
                        {{"id": "database_type", "title": "Type", "value": {{"string": "postgres"}}}},
                        {{"id": "type", "title": "Type", "value": {{"concealed": "redis-production-token-49"}}}},
                        {{"id": "host", "title": "Host", "value": {{"string": "db49.example"}}}}
                      ]
                    }}]
                  }}
                }},
                {{
                  "uuid": "long-otp-lbl-49",
                  "categoryUuid": "001",
                  "overview": {{"title": "Long OTP Label", "url": "https://longotp49.example"}},
                  "details": {{
                    "loginFields": [
                      {{"designation": "username", "value": "alice"}},
                      {{"designation": "password", "value": "pw49"}}
                    ],
                    "sections": [{{
                      "title": "2FA",
                      "fields": [
                        {{"id": "o1", "title": "one-time password", "value": {{"totp": "JBSWY3DPEHPK3PXP"}}}},
                        {{"id": "o2", "title": "{long_otp_label}", "value": {{"totp": "GEZDGNBVGY3TQOJQ\nKRUGS4ZANFZSAYJA"}}}}
                      ]
                    }}]
                  }}
                }}
              ]
            }}]
          }}]
        }}"#
    );
    let pux_prev = reg.parse_for_provider("onepassword", "r49.1pux.json", pux.as_bytes()).unwrap();
    let db49 = pux_prev.items.iter().find(|i| i.title == "Redis Prod").unwrap();
    assert_eq!(db49.dev_meta.db_engine, "PostgreSQL");
    assert!(
        db49.sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "password" && f.value == "redis-production-token-49"),
        "Fallback concealed DB `Type` MUST preserve verbatim secret instead of normalizing to `Redis` (`F835`): {:?}",
        db49.sections
    );
    let lotp49 = pux_prev.items.iter().find(|i| i.title == "Long OTP Label").unwrap();
    assert!(
        lotp49
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.field_type == "text" && f.label == "OTP Label" && f.value == long_otp_label),
        "Over-128-char custom OTP label truncated in per-URI labels MUST be preserved whole once (`F843`): {:?}",
        lotp49.sections
    );

    // (2) `F832`, `F833`, `F834`, `F836`, `F837`, `F838`, `F839`, `F841`: CXF regressions.
    let pk_in = keyfold_crypto::create_passkey_credential("in49.example", true).unwrap();
    let pk_cross = keyfold_crypto::create_passkey_credential("cross49.example", true).unwrap();
    // Pre-fill >2048 warnings via malformed items so `warnings` hits `MAX_WARNINGS` BEFORE the
    // malformed `ssh-key` item (`F837`).
    let mut filler_items = String::new();
    for i in 0..2100 {
        filler_items.push_str(&format!(
            r#"{{"id":"fill-{i}","title":"Fill{i}","credentials":[{{"type":"note","content":["bad"]}}]}},"#
        ));
    }
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r49",
            "fullName": "R49Vault",
            "items": [
              {{
                "id": "bad-pw-valid-user-49",
                "title": "BadPwValidUser",
                "scope": {{"urls": ["https://badpw49.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ["bad"]}}
                ]
              }},
              {{
                "id": "bad-api-key-valid-user-49",
                "title": "BadApiKeyValidUser",
                "credentials": [
                  {{"type": "api-key", "username": "ak49", "keyType": "AWS", "key": ["bad"]}}
                ]
              }},
              {{
                "id": "bad-meta-api-container-49",
                "title": "BadMetaApiContainer",
                "credentials": [
                  {{
                    "customFields": {{
                      "_0": {{"id": "a2V5Zm9sZC5tZXRhLmFwaQ", "label": "Keyfold API", "fields": "bad"}},
                      "recoveryCode": "must-rollback-meta49"
                    }}
                  }}
                ]
              }},
              {{
                "id": "bad-cf-all-elements-49",
                "title": "BadCfAllElements",
                "credentials": [
                  {{
                    "customFields": {{
                      "_0": {{"id": "a2V5Zm9sZC5tZXRhLmFwaQ", "label": "Keyfold API", "fields": [123, {{"label": "x", "value": ["bad"]}}]}},
                      "recoveryCode": "must-rollback-elems49"
                    }}
                  }}
                ]
              }},
              {{
                "id": "dup-pk-unnamed-first-49",
                "title": "DupPkUnnamedFirst",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_in}", "rpId": "in49.example", "userName": "", "userDisplayName": "Display B", "userHandle": "aW4=", "key": "{key_in}"}},
                  {{"type": "passkey", "credentialId": "{cid_in}", "rpId": "in49.example", "userName": "alice", "userDisplayName": "Display A", "userHandle": "aW4=", "key": "{key_in}"}}
                ]
              }},
              {{
                "id": "cross-pk-1-49",
                "title": "CrossPk",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_cr}", "rpId": "cross49.example", "userName": "", "userDisplayName": "Cross B", "userHandle": "Y3I=", "key": "{key_cr}"}}
                ]
              }},
              {{
                "id": "cross-pk-2-49",
                "title": "CrossPk",
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid_cr}", "rpId": "cross49.example", "userName": "alice", "userDisplayName": "Cross A", "userHandle": "Y3I=", "key": "{key_cr}"}}
                ]
              }},
              {{
                "id": "ssh-pubkey-conflict-49",
                "title": "SshPubKeyConflict",
                "credentials": [
                  {{"type": "custom-fields", "id": "a2V5Zm9sZC5tZXRhLnNlcnZlcg", "label": "Keyfold Server", "fields": [
                    {{"label": "host", "fieldType": "string", "value": "ssh49.example"}},
                    {{"label": "sshPublicKey", "fieldType": "string", "value": "ssh-ed25519 META-PUB-B"}}
                  ]}},
                  {{"type": "ssh-key", "keyType": "ed25519", "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nPAIR-PRIV-A\n-----END OPENSSH PRIVATE KEY-----", "publicKey": "ssh-ed25519 PAIR-PUB-A"}}
                ]
              }},
              {filler_items}
              {{
                "id": "bad-ssh-after-cap-49",
                "title": "BadSshAfterWarningCap",
                "credentials": [
                  {{"type": "ssh-key", "privateKey": ["bad"]}}
                ]
              }}
            ]
          }}]
        }}"#,
        cid_in = base64url_encode(&pk_in.credential_id),
        key_in = base64url_encode(pk_in.private_key_pkcs8.as_der()),
        cid_cr = base64url_encode(&pk_cross.credential_id),
        key_cr = base64url_encode(pk_cross.private_key_pkcs8.as_der()),
    );
    let cxf_prev = reg.parse_for_provider("cxf", "r49.cxf", cxf.as_bytes()).unwrap();
    let cxf_ser = cxf_prev.to_json_string();
    for refused_id in [
        "bad-pw-valid-user-49",
        "bad-api-key-valid-user-49",
        "bad-meta-api-container-49",
        "bad-cf-all-elements-49",
        "bad-ssh-after-cap-49",
    ] {
        assert!(
            !cxf_prev.items.iter().any(|i| i.source_id == refused_id),
            "Refused malformed credential `{refused_id}` MUST NOT emit item (`F832`/`F833`/`F834`/`F836`/`F837`)"
        );
    }
    assert!(!cxf_ser.contains("must-rollback-meta49") && !cxf_ser.contains("must-rollback-elems49"));
    assert!(
        cxf_prev
            .summary
            .warnings
            .iter()
            .any(|w| w.contains("duplicate_passkey_display_name_conflict:in49.example")),
        "Unnamed-first duplicate passkey MUST still warn display conflict (`F838`): {:?}",
        cxf_prev.summary.warnings
    );

    // B1: Cross-item CXF items convert independently (no cross-item username backfill).
    let cross_only_cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r49-cross",
            "items": [
              {{"id": "c1", "title": "CrossPk", "credentials": [{{"type": "passkey", "credentialId": "{cid_cr}", "rpId": "cross49.example", "userName": "", "userDisplayName": "Cross B", "userHandle": "Y3I=", "key": "{key_cr}"}}]}},
              {{"id": "c2", "title": "CrossPk", "credentials": [{{"type": "passkey", "credentialId": "{cid_cr}", "rpId": "cross49.example", "userName": "alice", "userDisplayName": "Cross A", "userHandle": "Y3I=", "key": "{key_cr}"}}]}}
            ]
          }}]
        }}"#,
        cid_cr = base64url_encode(&pk_cross.credential_id),
        key_cr = base64url_encode(pk_cross.private_key_pkcs8.as_der()),
    );
    let cross_prev = reg.parse_for_provider("cxf", "r49-cross.cxf", cross_only_cxf.as_bytes()).unwrap();
    let c1 = cross_prev.items.iter().find(|i| i.source_id == "c1").unwrap();
    let c2 = cross_prev.items.iter().find(|i| i.source_id == "c2").unwrap();
    assert_eq!(c1.username, "");
    assert_eq!(c2.username, "alice");

    // A3: A CXF item with both a healthy basic-auth credential and a damaged credential emits
    // the healthy item marked `has_damaged_credentials = true`, while rolling back every field
    // from the damaged credential itself.
    let partial_damaged = r#"{
      "version": {"major": 1, "minor": 0},
      "accounts": [{
        "id": "acc-a3",
        "items": [{
          "id": "partial-a3",
          "title": "PartialA3",
          "scope": {"urls": ["https://a3.example"]},
          "credentials": [
            {"type": "basic-auth", "username": {"fieldType": "string", "value": "alice"}, "password": {"fieldType": "concealed-string", "value": "good-pw"}},
            {"type": "api-key", "username": {"fieldType": "string", "value": "leaked-api-user"}, "key": {"fieldType": "concealed-string", "value": ["bad"]}}
          ]
        }]
      }]
    }"#;
    let partial_prev = reg.parse_for_provider("cxf", "a3-partial.cxf", partial_damaged.as_bytes()).unwrap();
    assert_eq!(partial_prev.items.len(), 1);
    assert!(partial_prev.items[0].has_damaged_credentials, "Damaged sibling credential MUST mark item as damaged (A3)");
    assert!(!partial_prev.to_json_string().contains("leaked-api-user"), "Refused sibling credential MUST leave zero side effects (A3)");

    // `F841`: Paired SSH private+public key A stay together in `dev_meta`, and conflicting server
    // metadata public key B is preserved as a custom field!
    let ssh49 = cxf_prev.items.iter().find(|i| i.source_id == "ssh-pubkey-conflict-49").unwrap();
    assert!(ssh49.dev_meta.ssh_private_key.contains("PAIR-PRIV-A"));
    assert_eq!(ssh49.dev_meta.ssh_public_key, "ssh-ed25519 PAIR-PUB-A");
    assert!(
        ssh49
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .any(|f| f.value == "ssh-ed25519 META-PUB-B"),
        "Conflicting server metadata SSH public key MUST be preserved (`F841`): {:?}",
        ssh49.sections
    );

    // (3) `F842`: CXF export preserves custom OTP field labels alongside standard `totp` creds.
    let exp_otp_item = MigratedVaultItem {
        source_id: "exp-otp-49".to_string(),
        source_vault: "Ops".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Custom OTP Labels Export".to_string(),
        domains: vec!["otpexp49.example".to_string()],
        username: "admin".to_string(),
        password: "pw".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![MigratedFieldSection {
            name: "运维".to_string(),
            fields: vec![
                MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "生产管理员".to_string(),
                    value: "JBSWY3DPEHPK3PXP".to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                },
                MigratedExtraField {
                    field_type: "otp".to_string(),
                    label: "备用管理员".to_string(),
                    value: "JBSWY3DPEHPK3PXP".to_string(),
                    region: String::new(),
                    postal: String::new(),
                    ..Default::default()
                },
            ],
        }],
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported = providers::cxf::export_items_to_cxf_json("Keyfold", &[exp_otp_item], 1_765_960_000);
    let exp_root = crate::json::parse_json(&exported).unwrap();
    assert!(
        providers::cxf::audit_cxf_structure(&exp_root).is_strict(),
        "Exported custom OTP labels MUST remain strictly CXF-compliant"
    );
    let reimp = reg.parse_for_provider("cxf", "r49-rt.cxf", exported.as_bytes()).unwrap();
    let rt_dump = reimp.to_json_string();
    assert!(rt_dump.contains("生产管理员") && rt_dump.contains("备用管理员"), "Both custom OTP labels MUST survive CXF export/re-import (`F842`): {rt_dump}");
    assert!(rt_dump.contains("运维"), "Parent section of custom OTP labels MUST survive export (`F842`)");

    // (4) `F847`: 1Password CSV with 15,000 distinct Password columns completes in linear/O(C log C) time.
    let mut csv_hdr = String::from("Title,Username");
    let mut csv_row = String::from("ManyPwCols,alice");
    for i in 0..15_000 {
        csv_hdr.push_str(",Password");
        csv_row.push_str(&format!(",pw{i}"));
    }
    let csv_doc = format!("{csv_hdr}\n{csv_row}\n");
    let t0 = std::time::Instant::now();
    let csv_prev = reg.parse_for_provider("onepassword", "many_pw.csv", csv_doc.as_bytes()).unwrap();
    assert!(t0.elapsed().as_secs() < 5, "15k Password columns took too long: {:?}", t0.elapsed());
    assert_eq!(csv_prev.items.len(), 1);
    assert_eq!(csv_prev.items[0].password, "pw0");
}

#[test]
fn r50_damaged_containers_seedless_otp_split_fields_identity_and_perf() {
    let reg = MigrationRegistry::default();
    let pk_a = keyfold_crypto::create_passkey_credential("b.example", true).unwrap();
    let pk_c = keyfold_crypto::create_passkey_credential("c.example", true).unwrap();
    let pk_a_cid = crate::base64url_encode(&pk_a.credential_id);
    let pk_a_priv = crate::base64url_encode(pk_a.private_key_pkcs8.as_der());
    let pk_c_cid = crate::base64url_encode(&pk_c.credential_id);
    let pk_c_priv = crate::base64url_encode(pk_c.private_key_pkcs8.as_der());

    // 1. `F848` + `F850` + `F852` + `F853`:
    let cxf = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc50",
            "items": [
              {{
                "id": "f848-note",
                "title": "Tagged Note",
                "tags": ["keep-tag"],
                "credentials": {{"not": "an-array"}}
              }},
              {{
                "id": "f850-seedless-otp",
                "title": "Seedless OTP Login",
                "scope": {{"urls": ["https://seedless.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "totp", "secret": "otpauth://totp/alice?issuer=Bank"}}
                ]
              }},
              {{
                "id": "f850-unsupported-sha512",
                "title": "SHA512 OTP Login",
                "scope": {{"urls": ["https://sha512.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "totp", "secret": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=6&period=30"}}
                ]
              }},
              {{
                "id": "f852-f853-split",
                "title": "Multi Account",
                "scope": {{"urls": ["https://a.example", "https://b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://b.example"]}},
                  {{"type": "totp", "secret": "otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP", "recoveryCode": "BOB-TOTP-REC"}},
                  {{
                    "passkey": {{
                      "_0": {{
                        "type": "passkey",
                        "credentialId": "{pk_a_cid}",
                        "rpId": "b.example",
                        "userName": "bob",
                        "userHandle": "Ym9i",
                        "key": "{pk_a_priv}",
                        "recoveryCode": "BOB-PK-REC"
                      }},
                      "wrapperAudit": "BOB-WRAP-AUDIT"
                    }}
                  }},
                  {{
                    "type": "passkey",
                    "credentialId": "{pk_c_cid}",
                    "rpId": "c.example",
                    "userName": "carol",
                    "userHandle": "Y2Fyb2w",
                    "key": "{pk_c_priv}",
                    "recoveryCode": "CAROL-PK-REC"
                  }}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r50.cxf", cxf.as_bytes()).unwrap();

    // `F848`: malformed credentials object on tagged note MUST propagate `has_damaged_credentials`.
    let f848 = prev.items.iter().find(|i| i.source_id == "f848-note").unwrap();
    assert_eq!(f848.item_kind, "secureNote");
    assert!(f848.has_damaged_credentials, "Malformed credentials container MUST mark item damaged (`F848`)");

    // `F850`: seedless OTP URI MUST mark damaged while complete SHA512 URI stays healthy.
    let f850_bad = prev.items.iter().find(|i| i.source_id == "f850-seedless-otp").unwrap();
    assert!(f850_bad.has_damaged_credentials, "Seedless OTP URI MUST mark item damaged (`F850`)");
    assert!(
        f850_bad.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "otpauth://totp/alice?issuer=Bank"),
        "Raw seedless URI text MUST still be preserved"
    );
    let f850_sha512 = prev.items.iter().find(|i| i.source_id == "f850-unsupported-sha512").unwrap();
    assert!(!f850_sha512.has_damaged_credentials, "Complete unsupported-algorithm OTP URI MUST NOT mark item damaged (`F850`)");
    assert!(
        f850_sha512.sections.iter().flat_map(|s| &s.fields).any(|f| f.value.contains("algorithm=SHA512")),
        "Unsupported SHA512 OTP URI MUST be preserved"
    );

    // Bob is a different account even though his RP is in scope. Passkey fields follow
    // their own account, while additional basic-auth and TOTP fields stay with the primary.
    let alice = prev.items.iter().find(|i| i.source_id == "f852-f853-split").unwrap();
    let carol = prev.items.iter().find(|i| i.username == "carol" && i.domains.contains(&"c.example".to_string())).unwrap();
    let dump_fields = |item: &MigratedVaultItem| -> String {
        item.sections
            .iter()
            .flat_map(|s| &s.fields)
            .map(|f| format!("{}={}", f.label, f.value))
            .collect::<Vec<_>>()
            .join("|")
    };
    let alice_dump = dump_fields(alice);
    let carol_dump = dump_fields(carol);
    assert!(!alice_dump.contains("CAROL-PK-REC"), "Carol passkey audit field MUST NOT leak to Alice (`F853`): {alice_dump}");
    assert!(carol_dump.contains("CAROL-PK-REC"), "Carol passkey audit field MUST follow Carol (`F853`): {carol_dump}");
    assert!(alice_dump.contains("BOB-TOTP-REC"));
    let bob = prev.items.iter().find(|i| i.username == "bob" && i.domains.contains(&"b.example".to_string())).unwrap();
    let bob_dump = dump_fields(bob);
    assert_eq!(bob.passkeys.len(), 1);
    for marker in ["BOB-PK-REC", "BOB-WRAP-AUDIT"] {
        assert!(!alice_dump.contains(marker));
        assert!(bob_dump.contains(marker));
    }

    // 2. `F851`: Open-handle file identity rejects same-content replacement at the original path!
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp = std::env::temp_dir().join(format!("kf-r50-identity-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let orig = tmp.join("export.cxf");
    let moved = tmp.join("export.orig.cxf");
    let payload = b"{\"version\":{\"major\":1,\"minor\":0},\"accounts\":[]}";
    std::fs::write(&orig, payload).unwrap();
    let (read_bytes, sha, opt_id) = crate::read_verified_export_file(&orig, 1024 * 1024).unwrap();
    assert_eq!(read_bytes, payload);
    let id = opt_id.expect("regular file MUST yield an ExportFileIdentity");
    // Move previewed file away and place a distinct file with IDENTICAL bytes at `orig`.
    std::fs::rename(&orig, &moved).unwrap();
    std::fs::write(&orig, payload).unwrap();
    // The portable Windows identity is made of timestamps. NTFS gives a file recreated under the
    // same name the old creation time, and both writes can land in one clock tick, so set a
    // distinct write time instead of relying on how much time passed.
    let later = std::fs::metadata(&moved).unwrap().modified().unwrap() + std::time::Duration::from_secs(2);
    std::fs::OpenOptions::new().write(true).open(&orig).unwrap().set_modified(later).unwrap();
    let err = shred_verified_for_core_test(&orig, Some(&sha), Some(id), 1024 * 1024)
        .unwrap_err();
    assert!(
        matches!(err, MigrationError::SecureShredRefused(ref r) if r == "source_file_identity_changed"),
        "Same-content replacement file MUST be refused by open-handle identity (`F851`): {err:?}"
    );
    assert_eq!(std::fs::read(&orig).unwrap(), payload, "Replacement backup file MUST remain intact");
    // Restoring the original file inode succeeds cleanly.
    std::fs::remove_file(&orig).unwrap();
    std::fs::rename(&moved, &orig).unwrap();
    shred_verified_for_core_test(&orig, Some(&sha), Some(id), 1024 * 1024).unwrap();
    assert!(!orig.exists());
    #[cfg(unix)]
    {
        let real = tmp.join("real.cxf");
        let link = tmp.join("link.cxf");
        std::fs::write(&real, payload).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let (lbytes, _, lid) = crate::read_verified_export_file(&link, 1024 * 1024).unwrap();
        assert_eq!(lbytes, payload);
        assert!(lid.is_none(), "Symlink MUST preview cleanly with identity = None");
    }
    let _ = std::fs::remove_dir_all(&tmp);

    // 3. `F860`: Duplicate passkeys without HMAC do NOT repeatedly decode/re-encode an existing large HMAC.
    let big_hmac = "A".repeat(65_536);
    let mut dup_creds = format!(
        r#"{{"type":"passkey","credentialId":"{pk_a_cid}","rpId":"b.example","userName":"bob","userHandle":"Ym9i","key":"{pk_a_priv}","fido2Extensions":{{"hmacSecret":{{"credWithUV":"{big_hmac}"}}}}}}"#
    );
    for _ in 0..2000 {
        dup_creds.push_str(&format!(
            r#",{{"type":"passkey","credentialId":"{pk_a_cid}","rpId":"b.example","userName":"bob","userHandle":"Ym9i","key":"{pk_a_priv}"}}"#
        ));
    }
    let hmac_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{"id":"i","title":"HmacDup","credentials":[{dup_creds}]}}]}}]}}"#
    );
    let t_hmac = std::time::Instant::now();
    let hmac_prev = reg.parse_for_provider("cxf", "r50-hmac.cxf", hmac_doc.as_bytes()).unwrap();
    assert!(t_hmac.elapsed().as_secs() < 5, "Duplicate passkey HMAC merge took too long (`F860`): {:?}", t_hmac.elapsed());
    assert_eq!(hmac_prev.items.len(), 1);
    assert_eq!(hmac_prev.items[0].passkeys.len(), 1);
    assert_eq!(hmac_prev.items[0].passkeys[0].hmac_secret.len(), big_hmac.len());

    // 4. `F862`: CXF export copies vault subtitle notes once per collection, not once per item.
    let big_note = "N".repeat(256 * 1024);
    let mut export_items = Vec::with_capacity(5_000);
    let mut item_vids = Vec::with_capacity(5_000);
    for i in 0..5_000 {
        let mut it = MigratedVaultItem::default();
        it.source_id = format!("it-{i}");
        it.source_vault = "Ops".to_string();
        it.item_kind = "login".to_string();
        it.title = format!("T{i}");
        it.domains = vec![format!("d{i}.example")];
        it.username = format!("u{i}");
        it.password = format!("p{i}");
        export_items.push(it);
        item_vids.push(Some("v-ops"));
    }
    let vaults_meta = [providers::cxf::CxfExportVaultMeta {
        id: "v-ops".to_string(),
        name: "Ops".to_string(),
        notes: big_note,
    }];
    let t_exp = std::time::Instant::now();
    let cxf_out = providers::cxf::export_items_to_cxf_json_with_vaults(
        "Keyfold",
        &export_items,
        &item_vids,
        &vaults_meta,
        &std::collections::BTreeMap::new(),
        1_765_960_000,
    );
    assert!(t_exp.elapsed().as_secs() < 5, "CXF export with large vault note took too long (`F862`): {:?}", t_exp.elapsed());
    assert!(cxf_out.contains("\"subtitle\":"));
}

#[test]
fn r51_damaged_otp_ext_float_attribution_budget_and_hmac_cache() {
    let reg = MigrationRegistry::default();
    let pk1 = keyfold_crypto::create_passkey_credential("ext51.example", true).unwrap();
    let pk2 = keyfold_crypto::create_passkey_credential("ext51b.example", true).unwrap();
    let pk3 = keyfold_crypto::create_passkey_credential("ext51c.example", true).unwrap();
    let cid1 = crate::base64url_encode(&pk1.credential_id);
    let key1 = crate::base64url_encode(pk1.private_key_pkcs8.as_der());
    let cid2 = crate::base64url_encode(&pk2.credential_id);
    let key2 = crate::base64url_encode(pk2.private_key_pkcs8.as_der());
    let cid3 = crate::base64url_encode(&pk3.credential_id);
    let key3 = crate::base64url_encode(pk3.private_key_pkcs8.as_der());

    let doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc51",
            "items": [
              {{
                "id": "f864-custom-seedless",
                "title": "Custom Seedless OTP",
                "scope": {{"urls": ["https://f864a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "custom-fields", "fields": [{{"fieldType": "totp", "label": "Broken", "value": "otpauth://totp/alice?issuer=Bank"}}]}}
                ]
              }},
              {{
                "id": "f864-custom-sha512",
                "title": "Custom SHA512 OTP",
                "scope": {{"urls": ["https://f864b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "custom-fields", "fields": [{{"fieldType": "totp", "label": "SHA512", "value": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512"}}]}}
                ]
              }},
              {{
                "id": "f865-empty-digits",
                "title": "Empty Digits OTP",
                "scope": {{"urls": ["https://f865a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "totp", "secret": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits="}}
                ]
              }},
              {{
                "id": "f865-empty-digits-outer-period",
                "title": "Empty Digits Outer Period",
                "scope": {{"urls": ["https://f865b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "totp", "secret": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=", "period": 30}}
                ]
              }},
              {{
                "id": "f866-bad-ext",
                "title": "Bad Fido2 Ext",
                "scope": {{"urls": ["https://ext51.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid1}", "rpId": "ext51.example", "userName": "alice", "userHandle": "YQ", "key": "{key1}", "fido2Extensions": ["bad"]}}
                ]
              }},
              {{
                "id": "f866-bad-hmac",
                "title": "Bad HMAC Ext",
                "scope": {{"urls": ["https://ext51b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid2}", "rpId": "ext51b.example", "userName": "alice", "userHandle": "YQ", "key": "{key2}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "!!!bad-b64!!!"}}}}}}
                ]
              }},
              {{
                "id": "f866-valid-unsupported-ext",
                "title": "Valid LargeBlob Ext",
                "scope": {{"urls": ["https://ext51c.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid3}", "rpId": "ext51c.example", "userName": "alice", "userHandle": "YQ", "key": "{key3}", "fido2Extensions": {{"largeBlob": {{"supported": true}}}}}}
                ]
              }},
              {{
                "id": "f867-sha512-bob",
                "title": "Split SHA512 Account",
                "scope": {{"urls": ["https://a51.example", "https://b51.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a51.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://b51.example"]}},
                  {{"type": "totp", "secret": "otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512", "recoveryCode": "BOB-SHA512-REC"}}
                ]
              }},
              {{
                "id": "f869-float-pw",
                "title": "Float Rounded Password",
                "scope": {{"urls": ["https://f869.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": {{"value": 9223372036854775809}}}}
                ]
              }},
              {{
                "id": "f869-float-pw-with-totp",
                "title": "Float Rounded Password With TOTP",
                "scope": {{"urls": ["https://f869b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": {{"value": 9223372036854775809}}}},
                  {{"type": "totp", "username": "alice", "secret": "JBSWY3DPEHPK3PXP"}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r51.cxf", doc.as_bytes()).unwrap();

    // `F864`: custom-fields TOTP distinguishes seedless damaged URI from complete SHA512 URI.
    let f864_bad = prev.items.iter().find(|i| i.source_id == "f864-custom-seedless").unwrap();
    assert!(f864_bad.has_damaged_credentials, "Seedless custom-field TOTP MUST mark item damaged (`F864`)");
    let f864_ok = prev.items.iter().find(|i| i.source_id == "f864-custom-sha512").unwrap();
    assert!(!f864_ok.has_damaged_credentials, "Complete SHA512 custom-field TOTP stays healthy (`F864`)");

    // `F865`: explicit empty `digits=` is malformed both with and without outer `period`.
    let f865_a = prev.items.iter().find(|i| i.source_id == "f865-empty-digits").unwrap();
    assert!(f865_a.has_damaged_credentials && f865_a.totp_secret.is_empty(), "Empty digits= MUST be marked damaged (`F865`)");
    let f865_b = prev.items.iter().find(|i| i.source_id == "f865-empty-digits-outer-period").unwrap();
    assert!(f865_b.has_damaged_credentials && f865_b.totp_secret.is_empty(), "Empty digits= + outer period MUST NOT coerce to 6 digits (`F865`)");

    // `F866`: malformed fido2Extensions / invalid HMAC sets damaged flag; valid unsupported largeBlob does not.
    let f866_ext = prev.items.iter().find(|i| i.source_id == "f866-bad-ext").unwrap();
    assert!(f866_ext.has_damaged_credentials && f866_ext.passkeys.len() == 1);
    let f866_hmac = prev.items.iter().find(|i| i.source_id == "f866-bad-hmac").unwrap();
    assert!(f866_hmac.has_damaged_credentials && f866_hmac.passkeys.len() == 1);
    let f866_ok = prev.items.iter().find(|i| i.source_id == "f866-valid-unsupported-ext").unwrap();
    assert!(!f866_ok.has_damaged_credentials && f866_ok.passkeys.len() == 1);

    // `F867` + `B2`: Complete unsupported SHA512 URI + its recoveryCode stay protected and healthy on the single item.
    let alice51 = prev.items.iter().find(|i| i.source_id == "f867-sha512-bob").unwrap();
    let dump = |it: &MigratedVaultItem| -> String {
        it.sections.iter().flat_map(|s| &s.fields).map(|f| format!("{}={}", f.label, f.value)).collect::<Vec<_>>().join("|")
    };
    assert!(dump(alice51).contains("SHA512") && dump(alice51).contains("BOB-SHA512-REC"));
    assert!(!alice51.has_damaged_credentials);

    // `F869`: Float-rounded password is refused atomically (zero fabricated rounded password) and marks damaged!
    assert!(
        prev.items.iter().all(|i| i.source_id != "f869-float-pw"),
        "Item whose only credential has a float-rounded password MUST be skipped atomically (`F869`)"
    );
    let f869b = prev.items.iter().find(|i| i.source_id == "f869-float-pw-with-totp").unwrap();
    assert!(f869b.has_damaged_credentials, "Float-rounded password MUST mark item damaged (`F869`)");
    assert!(f869b.password.is_empty(), "Float-rounded password MUST NOT fabricate a rounded secret (`F869`): {}", f869b.password);

    // `F870`: 100 KiB `!` outer username × 80 URIs without embedded account exceeds 32 MiB budget when TotpMark copy is charged.
    let big_user = "!".repeat(100 * 1024);
    let mut uris = String::new();
    for i in 0..80 {
        if i > 0 {
            uris.push('\n');
        }
        uris.push_str("otpauth://totp/?secret=JBSWY3DPEHPK3PXP");
    }
    let budget_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{"id":"b","title":"Budget870","credentials":[{{"type":"totp","username":"{big_user}","secret":"{}"}}]}}]}}]}}"#,
        uris.replace('\n', "\\n")
    );
    let budget_res = reg.parse_for_provider("cxf", "r51-budget.cxf", budget_doc.as_bytes());
    assert!(
        matches!(budget_res, Err(MigrationError::InputTooLarge)),
        "100 KiB user × 80 URIs incl. TotpMark copy MUST exceed 32 MiB budget (`F870`): {budget_res:?}"
    );

    // `F872`: 2 MiB `credWithUV` followed by 2,000 duplicates with short `credWithoutUV` completes fast without rescanning UV.
    let big_uv = "A".repeat(2 * 1024 * 1024);
    let mut creds872 = format!(
        r#"{{"type":"passkey","credentialId":"{cid1}","rpId":"ext51.example","userName":"alice","userHandle":"YQ","key":"{key1}","fido2Extensions":{{"hmacSecret":{{"credWithUV":"{big_uv}"}}}}}}"#
    );
    for _ in 0..2_000 {
        creds872.push_str(&format!(
            r#",{{"type":"passkey","credentialId":"{cid1}","rpId":"ext51.example","userName":"alice","userHandle":"YQ","key":"{key1}","fido2Extensions":{{"hmacSecret":{{"credWithoutUV":"AAAA"}}}}}}"#
        ));
    }
    let doc872 = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{"id":"i","title":"BigUV872","credentials":[{creds872}]}}]}}]}}"#
    );
    let t872 = std::time::Instant::now();
    let prev872 = reg.parse_for_provider("cxf", "r51-hmac-cache.cxf", doc872.as_bytes()).unwrap();
    assert!(t872.elapsed().as_secs() < 5, "Duplicate passkey with large UV + short NoUV took too long (`F872`): {:?}", t872.elapsed());
    assert_eq!(prev872.items[0].passkeys[0].hmac_secret.len(), big_uv.len() + 1 + 4);
    assert!(prev872.items[0].passkeys[0].hmac_secret.ends_with(":AAAA"));
}

#[test]
fn r52_scope_identity_unknown_otp_hmac_hotp_attribution_and_col_scaling() {
    let reg = MigrationRegistry::default();
    let pk1 = keyfold_crypto::create_passkey_credential("r52.example", true).unwrap();
    let pk2 = keyfold_crypto::create_passkey_credential("r52b.example", true).unwrap();
    let pk3 = keyfold_crypto::create_passkey_credential("r52c.example", true).unwrap();
    let cid1 = base64url_encode(&pk1.credential_id);
    let key1 = base64url_encode(pk1.private_key_pkcs8.as_der());
    let cid2 = base64url_encode(&pk2.credential_id);
    let key2 = base64url_encode(pk2.private_key_pkcs8.as_der());
    let cid3 = base64url_encode(&pk3.credential_id);
    let key3 = base64url_encode(pk3.private_key_pkcs8.as_der());
    let uv_a = base64url_encode(&[1u8; 32]);
    let uv_b = base64url_encode(&[2u8; 32]);
    let nouv_a = base64url_encode(&[3u8; 32]);

    let doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r52",
            "items": [
              {{
                "id": "f873-damaged-second",
                "title": "Damaged Secondary Second",
                "scope": {{"urls": ["https://a52.example", "https://b52.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a52.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": {{"value": ["bad"]}}, "urls": ["https://b52.example"], "recoveryCode": "LEAK-NO"}}
                ]
              }},
              {{
                "id": "f873-damaged-first",
                "title": "Damaged Secondary First",
                "scope": {{"urls": ["https://a52b.example", "https://b52b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "bob", "password": {{"value": ["bad"]}}, "urls": ["https://b52b.example"]}},
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a52b.example"]}}
                ]
              }},
              {{
                "id": "f874-protected-user-totp",
                "title": "Protected Primary + Bob TOTP",
                "scope": {{"urls": ["https://f874a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"fieldType": "concealed-string", "value": "alice"}}, "password": "AlicePw!1"}},
                  {{"type": "totp", "username": "bob", "secret": "JBSWY3DPEHPK3PXP"}}
                ]
              }},
              {{
                "id": "f874-protected-user-passkey",
                "title": "Protected Primary + Passkey",
                "scope": {{"urls": ["https://r52.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": {{"fieldType": "concealed-string", "value": "alice"}}, "password": ""}},
                  {{"type": "passkey", "credentialId": "{cid1}", "rpId": "r52.example", "userName": "alice", "userHandle": "YQ", "key": "{key1}"}}
                ]
              }},
              {{
                "id": "f876-unknown-bad-totp",
                "title": "Unknown Dual Secret OTP",
                "scope": {{"urls": ["https://f876a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "vendor-extra", "code": {{"fieldType": "totp", "value": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ"}}}}
                ]
              }},
              {{
                "id": "f876-unknown-good-totp",
                "title": "Unknown Valid OTP",
                "scope": {{"urls": ["https://f876b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-extra", "code": {{"fieldType": "totp", "value": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP"}}}}
                ]
              }},
              {{
                "id": "f877-dup-hmac-conflict",
                "title": "Duplicate Passkey UV Conflict",
                "scope": {{"urls": ["https://r52b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid2}", "rpId": "r52b.example", "userName": "alice", "userHandle": "YQ", "key": "{key2}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_a}"}}}}}},
                  {{"type": "passkey", "credentialId": "{cid2}", "rpId": "r52b.example", "userName": "alice", "userHandle": "YQ", "key": "{key2}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_b}"}}}}}}
                ]
              }},
              {{
                "id": "f877-dup-hmac-complementary",
                "title": "Duplicate Passkey Complementary HMAC",
                "scope": {{"urls": ["https://r52c.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid3}", "rpId": "r52c.example", "userName": "alice", "userHandle": "YQ", "key": "{key3}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_a}"}}}}}},
                  {{"type": "passkey", "credentialId": "{cid3}", "rpId": "r52c.example", "userName": "alice", "userHandle": "YQ", "key": "{key3}", "fido2Extensions": {{"hmacSecret": {{"credWithoutUV": "{nouv_a}"}}}}}}
                ]
              }},
              {{
                "id": "f878-hotp-no-counter",
                "title": "Counterless HOTP",
                "scope": {{"urls": ["https://f878a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "totp", "secret": "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP"}}
                ]
              }},
              {{
                "id": "f878-hotp-zero-counter",
                "title": "Zero Counter HOTP",
                "scope": {{"urls": ["https://f878b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "totp", "secret": "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0"}}
                ]
              }},
              {{
                "id": "f879-conflict-bob-totp",
                "title": "Conflicting Outer Digits Bob TOTP",
                "scope": {{"urls": ["https://a79.example", "https://b79.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a79.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://b79.example"]}},
                  {{"type": "totp", "secret": "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&digits=8", "digits": 6, "recoveryCode": "BOB-CONFLICT-REC"}}
                ]
              }},
              {{
                "id": "f879-malformed-outer-bob-totp",
                "title": "Malformed Outer Digits Bob TOTP",
                "scope": {{"urls": ["https://a79b.example", "https://b79b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a79b.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://b79b.example"]}},
                  {{"type": "totp", "secret": "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP", "digits": "bad", "recoveryCode": "BOB-MALF-REC"}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r52.cxf", doc.as_bytes()).unwrap();
    let dump = |it: &MigratedVaultItem| -> String {
        it.sections
            .iter()
            .flat_map(|s| &s.fields)
            .map(|f| format!("{}:{}={}", f.field_type, f.label, f.value))
            .collect::<Vec<_>>()
            .join("|")
    };

    // `F873` + `B2`: Damaged `basic-auth` rolls back atomically (no `LEAK-NO`) and marks item damaged.
    let f873_a = prev.items.iter().find(|i| i.source_id == "f873-damaged-second").unwrap();
    assert!(f873_a.has_damaged_credentials);
    assert!(!dump(f873_a).contains("LEAK-NO"));
    let f873_b = prev.items.iter().find(|i| i.source_id == "f873-damaged-first").unwrap();
    assert!(f873_b.has_damaged_credentials);

    // `F874`: protected primary username stays empty in plaintext; never borrows Bob TOTP or passkey user.
    let f874_a = prev.items.iter().find(|i| i.source_id == "f874-protected-user-totp").unwrap();
    assert!(f874_a.username.is_empty(), "Protected primary MUST NOT borrow TOTP username (`F874`): {}", f874_a.username);
    assert!(dump(f874_a).contains("password:Username (Protected)=alice"));
    let f874_b = prev.items.iter().find(|i| i.source_id == "f874-protected-user-passkey").unwrap();
    assert!(f874_b.username.is_empty(), "Protected primary MUST NOT borrow passkey username (`F874`): {}", f874_b.username);
    assert!(dump(f874_b).contains("password:Username (Protected)=alice"));

    // `B3`: Unrecognized third-party `vendor-extra` credentials are skipped atomically with warning + damaged flag.
    let f876_bad = prev.items.iter().find(|i| i.source_id == "f876-unknown-bad-totp").unwrap();
    assert!(f876_bad.has_damaged_credentials);
    assert!(f876_bad.sections.iter().flat_map(|s| &s.fields).all(|f| f.field_type != "otp"));
    let f876_ok = prev.items.iter().find(|i| i.source_id == "f876-unknown-good-totp").unwrap();
    assert!(f876_ok.has_damaged_credentials);
    assert!(f876_ok.sections.iter().flat_map(|s| &s.fields).all(|f| f.field_type != "otp"));

    // `F877` + `B2`: Conflicting duplicate passkey HMAC poisons/refuses the passkey atomically & marks damaged;
    // complementary UV + noUV halves merge cleanly and stay healthy.
    let f877_bad = prev.items.iter().find(|i| i.source_id == "f877-dup-hmac-conflict").unwrap();
    assert!(f877_bad.has_damaged_credentials, "Conflicting duplicate passkey HMAC MUST mark damaged (`F877`)");
    assert!(f877_bad.passkeys.is_empty(), "Conflicting duplicate passkey HMAC MUST be refused atomically (`B2`)");
    let f877_ok = prev.items.iter().find(|i| i.source_id == "f877-dup-hmac-complementary").unwrap();
    assert!(!f877_ok.has_damaged_credentials, "Complementary duplicate passkey HMAC stays healthy (`F877`)");
    assert_eq!(f877_ok.passkeys[0].hmac_secret, format!("{uv_a}:{nouv_a}"));

    // `F878`: counterless HOTP is damaged; `counter=0` HOTP is healthy (still preserved as protected field).
    let f878_bad = prev.items.iter().find(|i| i.source_id == "f878-hotp-no-counter").unwrap();
    assert!(f878_bad.has_damaged_credentials, "Counterless HOTP URI MUST mark damaged (`F878`)");
    assert!(dump(f878_bad).contains("password:") && dump(f878_bad).contains("otpauth://hotp/alice"));
    let f878_ok = prev.items.iter().find(|i| i.source_id == "f878-hotp-zero-counter").unwrap();
    assert!(!f878_ok.has_damaged_credentials, "HOTP with counter=0 stays complete/healthy (`F878`)");
    assert!(dump(f878_ok).contains("counter=0"));

    // `F879` + `B2`: Conflicting or malformed outer TOTP params preserve raw URI + recoveryCode on primary and mark damaged.
    let it79 = prev.items.iter().find(|i| i.source_id == "f879-conflict-bob-totp").unwrap();
    assert!(dump(it79).contains("BOB-CONFLICT-REC") && dump(it79).contains("digits=8"));
    assert!(it79.has_damaged_credentials);

    let it79b = prev.items.iter().find(|i| i.source_id == "f879-malformed-outer-bob-totp").unwrap();
    assert!(dump(it79b).contains("BOB-MALF-REC") && dump(it79b).contains("Acme:bob"));
    assert!(it79b.has_damaged_credentials);

    // `F884`: 5,000 items referencing a 256 KiB collection ID resolve via O(1) `meta_idx` without O(N * |col_id|) slowdown.
    let big_col_id = "C".repeat(256 * 1024);
    let mut col_refs = String::new();
    let mut items_json = String::new();
    for i in 0..5_000 {
        if i > 0 {
            col_refs.push(',');
            items_json.push(',');
        }
        col_refs.push_str(&format!(r#"{{"itemId":"it{i}"}}"#));
        items_json.push_str(&format!(
            r#"{{"id":"it{i}","title":"T{i}","credentials":[{{"type":"note","content":"n"}}]}}"#
        ));
    }
    let scale_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","collections":[{{"id":"{big_col_id}","title":"Vault884","items":[{col_refs}]}}],"items":[{items_json}]}}]}}"#
    );
    let t884 = std::time::Instant::now();
    let prev884 = reg.parse_for_provider("cxf", "r52-col-scale.cxf", scale_doc.as_bytes()).unwrap();
    assert!(t884.elapsed().as_secs() < 5, "5,000 items sharing 256 KiB col_id took too long (`F884`): {:?}", t884.elapsed());
    assert_eq!(prev884.items.len(), 5_000);
    assert!(prev884.items.iter().all(|it| it.source_vault == "Vault884"));
}

#[test]
fn r53_last_domain_totp_id_label_passkey_id_gauth_nested_and_multi_col() {
    let reg = MigrationRegistry::default();
    let pk1 = keyfold_crypto::create_passkey_credential("r53.example", true).unwrap();
    let pk2 = keyfold_crypto::create_passkey_credential("r53b.example", true).unwrap();
    let cid1 = base64url_encode(&pk1.credential_id);
    let key1 = base64url_encode(pk1.private_key_pkcs8.as_der());
    let cid2 = base64url_encode(&pk2.credential_id);
    let key2 = base64url_encode(pk2.private_key_pkcs8.as_der());

    // Build a single-account Google Authenticator migration URI for `bob` (SHA1, 6 digits, 30s):
    let mut param = Vec::new();
    let secret_bytes = b"Hello!12345";
    param.push(0x0A);
    param.push(secret_bytes.len() as u8);
    param.extend_from_slice(secret_bytes);
    let name_bytes = b"Acme:bob";
    param.push(0x12);
    param.push(name_bytes.len() as u8);
    param.extend_from_slice(name_bytes);
    param.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, 0x02]); // SHA1, 6 digits, TOTP
    let mut payload = Vec::new();
    payload.push(0x0A);
    payload.push(param.len() as u8);
    payload.extend_from_slice(&param);
    // Standard base64url (accepted by percent_decode + base64 decoder)
    let gauth_b64 = base64url_encode(&payload);
    let gauth_bob_uri = format!("otpauth-migration://offline?data={gauth_b64}");

    let doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r53",
            "items": [
              {{
                "id": "f885-last-domain",
                "title": "Last Domain Damaged Secondary",
                "scope": {{"urls": ["https://b885.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "AlicePw!1"}},
                  {{"type": "basic-auth", "username": "bob", "password": {{"value": ["bad"]}}, "urls": ["https://b885.example"]}}
                ]
              }},
              {{
                "id": "f886-malformed-totp-user",
                "title": "Malformed TOTP User",
                "scope": {{"urls": ["https://f886.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "totp", "username": ["bob"], "secret": "JBSWY3DPEHPK3PXP"}}
                ]
              }},
              {{
                "id": "f887-label-totp-valid",
                "title": "Question Label Valid TOTP",
                "scope": {{"urls": ["https://f887a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "custom-fields", "fields": [{{"fieldType": "totp", "label": "密保验证码", "value": "JBSWY3DPEHPK3PXP"}}]}}
                ]
              }},
              {{
                "id": "f887-label-totp-damaged",
                "title": "Question Label Dual-Secret TOTP",
                "scope": {{"urls": ["https://f887b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "custom-fields", "fields": [{{"fieldType": "totp", "label": "密保验证码", "value": "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ"}}]}}
                ]
              }},
              {{
                "id": "f888-malformed-pk-user",
                "title": "Malformed Passkey UserName",
                "scope": {{"urls": ["https://r53.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid1}", "rpId": "r53.example", "userName": ["bob"], "userHandle": "YQ", "key": "{key1}"}}
                ]
              }},
              {{
                "id": "f888-malformed-pk-display",
                "title": "Malformed Passkey DisplayName",
                "scope": {{"urls": ["https://r53b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid2}", "rpId": "r53b.example", "userName": "alice", "userDisplayName": ["Alice"], "userHandle": "YQ", "key": "{key2}"}}
                ]
              }},
              {{
                "id": "f889-gauth-agreeing",
                "title": "GAuth Agreeing Outer Digits",
                "scope": {{"urls": ["https://a889.example", "https://b889.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a889.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://b889.example"]}},
                  {{"type": "totp", "secret": "{gauth_bob_uri}", "digits": 6, "recoveryCode": "BOB-GAUTH-OK"}}
                ]
              }},
              {{
                "id": "f889-gauth-conflicting",
                "title": "GAuth Conflicting Outer Digits",
                "scope": {{"urls": ["https://a889b.example", "https://b889b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://a889b.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://b889b.example"]}},
                  {{"type": "totp", "secret": "{gauth_bob_uri}", "digits": 8, "recoveryCode": "BOB-GAUTH-CONFLICT"}}
                ]
              }},
              {{
                "id": "f890-nested-unknown-healthy",
                "title": "Nested Unknown Container Healthy",
                "scope": {{"urls": ["https://f890a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-extra", "details": {{"code": {{"fieldType": "totp", "value": "JBSWY3DPEHPK3PXP"}}}}}}
                ]
              }},
              {{
                "id": "f890-nested-unknown-damaged",
                "title": "Nested Unknown Container Damaged",
                "scope": {{"urls": ["https://f890b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-extra", "details": {{"code": {{"fieldType": "totp", "value": ["bad"]}}}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r53.cxf", doc.as_bytes()).unwrap();
    let dump = |it: &MigratedVaultItem| -> String {
        it.sections
            .iter()
            .flat_map(|s| &s.fields)
            .map(|f| format!("{}:{}={}", f.field_type, f.label, f.value))
            .collect::<Vec<_>>()
            .join("|")
    };

    // `F885` + `B2`: Damaged secondary marks item damaged while item-level `scope.urls` stays intact.
    let f885 = prev.items.iter().find(|i| i.source_id == "f885-last-domain").unwrap();
    assert!(f885.has_damaged_credentials);

    // `F886`: Malformed `totp.username` marks damaged so `overwrite` cannot clobber healthy password!
    let f886 = prev.items.iter().find(|i| i.source_id == "f886-malformed-totp-user").unwrap();
    assert!(f886.has_damaged_credentials, "Malformed totp.username MUST mark item damaged (`F886`)");

    // `F887`: Explicit `fieldType: "totp"` beats "密保" label heuristic for BOTH valid and damaged OTPs!
    let f887_ok = prev.items.iter().find(|i| i.source_id == "f887-label-totp-valid").unwrap();
    assert!(!f887_ok.has_damaged_credentials);
    assert!(f887_ok.sections.iter().flat_map(|s| &s.fields).any(|f| f.field_type == "otp" && f.label == "密保验证码"));
    let f887_bad = prev.items.iter().find(|i| i.source_id == "f887-label-totp-damaged").unwrap();
    assert!(f887_bad.has_damaged_credentials, "Dual-secret totp with 密保 label MUST be marked damaged (`F887`)");
    assert!(f887_bad.sections.iter().flat_map(|s| &s.fields).all(|f| f.field_type != "question" && f.field_type != "otp"));

    // `F888`: Malformed passkey `userName` is refused atomically; malformed `userDisplayName` flags damaged.
    let f888_u = prev.items.iter().find(|i| i.source_id == "f888-malformed-pk-user").unwrap();
    assert!(f888_u.passkeys.is_empty(), "Malformed passkey userName MUST NOT become anonymous passkey on primary (`F888`)");
    assert!(f888_u.has_damaged_credentials);
    let f888_d = prev.items.iter().find(|i| i.source_id == "f888-malformed-pk-display").unwrap();
    assert_eq!(f888_d.passkeys.len(), 1);
    assert!(f888_d.has_damaged_credentials, "Malformed passkey userDisplayName MUST mark damaged (`F888`)");

    // `F889` + `B2`: Single-account `otpauth-migration://` with agreeing outer `digits: 6` converts healthy;
    // with conflicting outer `digits: 8` marks damaged and preserves URI + recoveryCode on primary.
    let it889 = prev.items.iter().find(|i| i.source_id == "f889-gauth-agreeing").unwrap();
    assert!(!it889.has_damaged_credentials, "Agreeing outer digits on GAuth URI MUST stay healthy (`F889`)");
    assert!(!it889.totp_secret.is_empty());
    assert!(dump(it889).contains("BOB-GAUTH-OK"));

    let it889b = prev.items.iter().find(|i| i.source_id == "f889-gauth-conflicting").unwrap();
    assert!(it889b.has_damaged_credentials, "Conflicting outer digits on GAuth URI MUST mark damaged (`F889`)");
    assert!(dump(it889b).contains("BOB-GAUTH-CONFLICT") && dump(it889b).contains("otpauth-migration://"));

    // `B3`: Unrecognized `vendor-extra` credentials are skipped atomically with damaged flag.
    let f890_ok = prev.items.iter().find(|i| i.source_id == "f890-nested-unknown-healthy").unwrap();
    assert!(f890_ok.has_damaged_credentials);
    let f890_bad = prev.items.iter().find(|i| i.source_id == "f890-nested-unknown-damaged").unwrap();
    assert!(f890_bad.has_damaged_credentials);

    // `F895`: Two collections with 256 KiB common prefix differing at the last byte, sharing 2,500 items,
    // check multiple-collection membership in O(1) via compact group IDs!
    let shared_prefix = "P".repeat(256 * 1024);
    let col_a = format!("{shared_prefix}A");
    let col_b = format!("{shared_prefix}B");
    let mut refs = String::new();
    let mut items_json = String::new();
    for i in 0..2_500 {
        if i > 0 {
            refs.push(',');
            items_json.push(',');
        }
        refs.push_str(&format!(r#"{{"itemId":"m{i}"}}"#));
        items_json.push_str(&format!(
            r#"{{"id":"m{i}","title":"M{i}","credentials":[{{"type":"note","content":"x"}}]}}"#
        ));
    }
    let multi_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","collections":[{{"id":"{col_a}","title":"ColA","items":[{refs}]}},{{"id":"{col_b}","title":"ColB","items":[{refs}]}}],"items":[{items_json}]}}]}}"#
    );
    let t895 = std::time::Instant::now();
    let prev895 = reg.parse_for_provider("cxf", "r53-multi-col.cxf", multi_doc.as_bytes()).unwrap();
    assert!(t895.elapsed().as_secs() < 5, "Multi-collection check with 256 KiB shared-prefix col IDs took too long (`F895`): {:?}", t895.elapsed());
    assert_eq!(prev895.items.len(), 2_500);
    assert!(prev895.summary.warnings.iter().any(|w| w.contains("multiple_collection_membership")));
}

#[test]
fn r54_exclusive_scope_hmac_backfill_split_damage_nested_concealed_hotp_note_pw_and_trim_export() {
    let reg = MigrationRegistry::default();
    let pk98 = keyfold_crypto::create_passkey_credential("r54-98.example", true).unwrap();
    let pk99 = keyfold_crypto::create_passkey_credential("r54-99.example", true).unwrap();
    let pk01 = keyfold_crypto::create_passkey_credential("r54-01.example", true).unwrap();
    let cid98 = base64url_encode(&pk98.credential_id);
    let key98 = base64url_encode(pk98.private_key_pkcs8.as_der());
    let cid99 = base64url_encode(&pk99.credential_id);
    let key99 = base64url_encode(pk99.private_key_pkcs8.as_der());
    let cid01 = base64url_encode(&pk01.credential_id);
    let key01 = base64url_encode(pk01.private_key_pkcs8.as_der());
    let uv_a = base64url_encode(&[11u8; 32]);
    let uv_b = base64url_encode(&[22u8; 32]);

    let doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r54",
            "items": [
              {{
                "id": "f897-all-claimed",
                "title": "All Scope Claimed By Secondaries",
                "scope": {{"urls": ["https://b97.example", "https://c97.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "AlicePw!1"}},
                  {{"type": "basic-auth", "username": "bob", "password": "BobPw!2", "urls": ["https://b97.example"]}},
                  {{"type": "basic-auth", "username": "carol", "password": "CarolPw!3", "urls": ["https://c97.example"]}}
                ]
              }},
              {{
                "id": "f898-local-conflict-a",
                "title": "Local UV Conflict A",
                "scope": {{"urls": ["https://r54-98.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA"}},
                  {{"type": "passkey", "credentialId": "{cid98}", "rpId": "r54-98.example", "userName": "alice", "userHandle": "YQ", "key": "{key98}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_a}"}}}}}},
                  {{"type": "passkey", "credentialId": "{cid98}", "rpId": "r54-98.example", "userName": "alice", "userHandle": "YQ", "key": "{key98}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_b}"}}}}}}
                ]
              }},
              {{
                "id": "f898-healthy-b",
                "title": "Healthy Companion B",
                "scope": {{"urls": ["https://r54-98.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwB"}},
                  {{"type": "passkey", "credentialId": "{cid98}", "rpId": "r54-98.example", "userName": "alice", "userHandle": "YQ", "key": "{key98}"}}
                ]
              }},
              {{
                "id": "f899-split-source-a",
                "title": "Split Source A",
                "scope": {{"urls": ["https://a99.example", "https://r54-99.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA99", "urls": ["https://a99.example"]}},
                  {{"type": "basic-auth", "username": "bob", "password": "pwB99", "urls": ["https://r54-99.example"]}},
                  {{"type": "passkey", "credentialId": "{cid99}", "rpId": "r54-99.example", "userName": "bob", "userHandle": "YQ", "key": "{key99}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_a}"}}}}}}
                ]
              }},
              {{
                "id": "f899-conflict-source-b",
                "title": "Conflict Source B",
                "scope": {{"urls": ["https://r54-99.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "carol", "password": "pwC99"}},
                  {{"type": "passkey", "credentialId": "{cid99}", "rpId": "r54-99.example", "userName": "bob", "userHandle": "YQ", "key": "{key99}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_b}"}}}}}}
                ]
              }},
              {{
                "id": "f900-unknown-nested-concealed",
                "title": "Unknown Nested Concealed Wrapper",
                "scope": {{"urls": ["https://f900a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-extra", "auth": {{"fieldType": "concealed-string", "value": {{"value": "secret900"}}, "hint": "x"}}}}
                ]
              }},
              {{
                "id": "f900-unknown-nested-totp",
                "title": "Unknown Nested TOTP Wrapper",
                "scope": {{"urls": ["https://f900b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "vendor-extra", "auth": {{"fieldType": "totp", "value": {{"value": "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ"}}, "hint": "x"}}}}
                ]
              }},
              {{
                "id": "f901-masked-rp-alias",
                "title": "Malformed RP Alias Masked By Valid Alias",
                "scope": {{"urls": ["https://r54-01.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid01}", "rpId": ["a.example"], "relyingPartyIdentifier": "r54-01.example", "userName": "alice", "userHandle": "YQ", "key": "{key01}"}}
                ]
              }},
              {{
                "id": "f901-masked-cred-alias",
                "title": "Malformed CredID Alias Masked By Valid Alias",
                "scope": {{"urls": ["https://r54-01.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": ["bad"], "credentialID": "{cid01}", "rpId": "r54-01.example", "userName": "alice", "userHandle": "YQ", "key": "{key01}"}}
                ]
              }},
              {{
                "id": "f906-hotp-agree-outer",
                "title": "HOTP Agreeing Outer Digits",
                "scope": {{"urls": ["https://f906a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "totp", "secret": "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0&digits=6", "digits": 6}}
                ]
              }},
              {{
                "id": "f906-hotp-conflict-outer",
                "title": "HOTP Conflicting Outer Digits",
                "scope": {{"urls": ["https://f906b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": ""}},
                  {{"type": "totp", "secret": "otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=0&digits=6", "digits": 8}}
                ]
              }},
              {{
                "id": "f908-note-dup-pw",
                "title": "Secure Note Duplicate Omitted FieldType Password",
                "credentials": [
                  {{"type": "note", "content": "Body"}},
                  {{"type": "custom-fields", "id": "a2V5Zm9sZC5tZXRhLm5vdGU", "label": "Keyfold Secure Note", "fields": [
                    {{"label": "password", "value": "FirstNotePw!1"}},
                    {{"label": "password", "value": "SecondNotePw!2"}}
                  ]}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r54.cxf", doc.as_bytes()).unwrap();

    // `B2`: Extra `basic-auth` credentials stay on primary item as protected fields (`Additional Login 2/3`).
    let alice97 = prev.items.iter().find(|i| i.source_id == "f897-all-claimed").unwrap();
    assert_eq!(alice97.username, "alice");
    assert!(alice97.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "BobPw!2"));
    assert!(alice97.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "CarolPw!3"));

    // `B1` + `B2`: Item A's conflicting UV passkey is refused atomically (0 passkeys, damaged);
    // companion Item B stays completely independent & healthy with empty HMAC.
    let item98_a = prev.items.iter().find(|i| i.source_id == "f898-local-conflict-a").unwrap();
    let item98_b = prev.items.iter().find(|i| i.source_id == "f898-healthy-b").unwrap();
    assert!(item98_a.has_damaged_credentials && item98_a.passkeys.is_empty());
    assert!(!item98_b.has_damaged_credentials, "Healthy companion B stays healthy (`B1`)");
    assert!(item98_b.passkeys[0].hmac_secret.is_empty());

    // `B1`: Cross-item HMAC values convert independently without mutating unrelated items.
    let item99_a = prev.items.iter().find(|i| i.source_id == "f899-split-source-a").unwrap();
    let item99_b = prev.items.iter().find(|i| i.source_id == "f899-conflict-source-b").unwrap();
    assert!(!item99_a.has_damaged_credentials && !item99_b.has_damaged_credentials);

    // `B3`: Unrecognized `vendor-extra` credentials are skipped atomically with zero plaintext leakage!
    let f900_c = prev.items.iter().find(|i| i.source_id == "f900-unknown-nested-concealed").unwrap();
    assert!(f900_c.has_damaged_credentials);
    assert!(f900_c.sections.iter().flat_map(|s| &s.fields).all(|f| f.value != "secret900"));
    let f900_t = prev.items.iter().find(|i| i.source_id == "f900-unknown-nested-totp").unwrap();
    assert!(f900_t.has_damaged_credentials);
    assert!(f900_t.sections.iter().flat_map(|s| &s.fields).all(|f| f.field_type != "otp"));

    // `F901`: Malformed rpId / credentialId alias MUST NOT be masked by a valid sibling alias!
    let f901_rp = prev.items.iter().find(|i| i.source_id == "f901-masked-rp-alias").unwrap();
    assert!(f901_rp.passkeys.is_empty() && f901_rp.has_damaged_credentials);
    let f901_cid = prev.items.iter().find(|i| i.source_id == "f901-masked-cred-alias").unwrap();
    assert!(f901_cid.passkeys.is_empty() && f901_cid.has_damaged_credentials);

    // `F906`: Complete HOTP with agreeing outer `digits: 6` stays healthy; conflicting `digits: 8` marks damaged!
    let f906_ok = prev.items.iter().find(|i| i.source_id == "f906-hotp-agree-outer").unwrap();
    assert!(!f906_ok.has_damaged_credentials, "HOTP with agreeing outer digits=6 MUST stay healthy (`F906`)");
    let f906_bad = prev.items.iter().find(|i| i.source_id == "f906-hotp-conflict-outer").unwrap();
    assert!(f906_bad.has_damaged_credentials, "HOTP with conflicting outer digits=8 MUST mark damaged (`F906`)");

    // `F908`: Duplicate omitted-fieldType `password` field in `Keyfold Secure Note` stays concealed `"password"`!
    let f908 = prev.items.iter().find(|i| i.source_id == "f908-note-dup-pw").unwrap();
    assert_eq!(f908.password, "FirstNotePw!1");
    let sec_pw = f908.sections.iter().flat_map(|s| &s.fields).find(|f| f.value == "SecondNotePw!2").unwrap();
    assert_eq!(sec_pw.field_type, "password", "Fallback duplicate note password MUST default to concealed (`F908`)");

    // `F909`: Domainless Login with trimmed reserved section `" Keyfold Server "` keeps `keyfold.user` on CXF roundtrip!
    let login_with_padded_sec = MigratedVaultItem {
        source_id: "f909-1".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Padded Reserved Section Login".to_string(),
        domains: Vec::new(),
        username: "alice".to_string(),
        password: "pw".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![MigratedFieldSection {
            name: " Keyfold Server ".to_string(),
            fields: vec![MigratedExtraField {
                field_type: "text".to_string(),
                label: "Host".to_string(),
                value: "10.0.0.1".to_string(),
                region: String::new(),
                postal: String::new(),
                ..Default::default()
            }],
        }],
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported909 = providers::cxf::export_items_to_cxf_json(
        "Keyfold",
        std::slice::from_ref(&login_with_padded_sec),
        1765900909,
    );
    let rt909 = reg.parse_for_provider("cxf", "r54-f909.cxf", exported909.as_bytes()).unwrap();
    assert_eq!(rt909.items[0].item_kind, "login", "Trimmed reserved section MUST NOT mutate Login into Server on CXF roundtrip (`F909`)");
}

#[test]
fn r55_hmac_alias_conflict_db_deduct_str_urls_root_editable_pk_user_order_split_otp_empty() {
    let reg = MigrationRegistry::default();
    let pk10 = keyfold_crypto::create_passkey_credential("r55-10.example", true).unwrap();
    let cid10 = base64url_encode(&pk10.credential_id);
    let key10 = base64url_encode(pk10.private_key_pkcs8.as_der());
    let pk10_no = keyfold_crypto::create_passkey_credential("r55-10n.example", true).unwrap();
    let cid10_no = base64url_encode(&pk10_no.credential_id);
    let key10_no = base64url_encode(pk10_no.private_key_pkcs8.as_der());
    let pk12 = keyfold_crypto::create_passkey_credential("r55-12.example", true).unwrap();
    let key12 = base64url_encode(pk12.private_key_pkcs8.as_der());
    let pk14 = keyfold_crypto::create_passkey_credential("shared914.example", true).unwrap();
    let cid14 = base64url_encode(&pk14.credential_id);
    let key14 = base64url_encode(pk14.private_key_pkcs8.as_der());
    let pk15 = keyfold_crypto::create_passkey_credential("r55-15.example", true).unwrap();
    let cid15 = base64url_encode(&pk15.credential_id);
    let key15 = base64url_encode(pk15.private_key_pkcs8.as_der());
    let pk16 = keyfold_crypto::create_passkey_credential("bob916.example", true).unwrap();
    let cid16 = base64url_encode(&pk16.credential_id);
    let key16 = base64url_encode(pk16.private_key_pkcs8.as_der());

    let uv_x = base64url_encode(&[0x11; 32]);
    let uv_y = base64url_encode(&[0x22; 32]);
    let db_meta_id = base64url_encode(b"keyfold.meta.database");

    // Build a valid single-entry `otpauth-migration://` TOTP (SHA1, 6 digits) for `F917`.
    let mut e_mig = Vec::new();
    let sec = b"1234567890";
    e_mig.push(0x0a);
    e_mig.push(sec.len() as u8);
    e_mig.extend_from_slice(sec);
    e_mig.push(0x12);
    e_mig.push(8);
    e_mig.extend_from_slice(b"Bank:bob");
    e_mig.push(0x1a);
    e_mig.push(4);
    e_mig.extend_from_slice(b"Bank");
    e_mig.extend_from_slice(&[0x20, 0x01, 0x28, 0x01, 0x30, 0x02]);
    let mut proto_mig = Vec::new();
    proto_mig.push(0x0a);
    proto_mig.push(e_mig.len() as u8);
    proto_mig.extend_from_slice(&e_mig);
    let mig_uri = format!("otpauth-migration://offline?data={}", base64url_encode(&proto_mig));
    let totp_uri = "otpauth://totp/Corp:alice?secret=JBSWY3DPEHPK3PXP&issuer=Corp&digits=6";

    let doc = format!(
        r#"{{
          "header": {{"version": {{"major": 1, "minor": 0}}, "exporter": "Test", "timestamp": 1765900955}},
          "accounts": [{{
            "id": "acct-r55",
            "userName": "Personal",
            "items": [
              {{
                "id": "f910-alias-conflict-a",
                "title": "Single Passkey UV Alias Conflict A",
                "scope": {{"urls": ["https://r55-10.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid10}", "rpId": "r55-10.example", "userName": "alice", "userHandle": "YQ", "key": "{key10}", "fido2Extensions": {{"hmacCredentials": {{"credWithUV": "{uv_x}", "credentialWithUV": "{uv_y}"}}}}}}
                ]
              }},
              {{
                "id": "f910-healthy-b",
                "title": "Healthy Companion B",
                "scope": {{"urls": ["https://r55-10.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid10}", "rpId": "r55-10.example", "userName": "alice", "userHandle": "YQ", "key": "{key10}"}}
                ]
              }},
              {{
                "id": "f910-nouv-conflict-a",
                "title": "Single Passkey NoUV Alias Conflict A",
                "scope": {{"urls": ["https://r55-10n.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid10_no}", "rpId": "r55-10n.example", "userName": "alice", "userHandle": "YQ", "key": "{key10_no}", "fido2Extensions": {{"hmacCredentials": {{"credWithoutUV": "{uv_x}", "credentialWithoutUV": "{uv_y}"}}}}}}
                ]
              }},
              {{
                "id": "f910-nouv-healthy-b",
                "title": "Healthy NoUV Companion B",
                "scope": {{"urls": ["https://r55-10n.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid10_no}", "rpId": "r55-10n.example", "userName": "alice", "userHandle": "YQ", "key": "{key10_no}"}}
                ]
              }},
              {{
                "id": "f911-db-refused-bob",
                "title": "DB With Refused Secondary Host",
                "scope": {{"urls": ["https://bob911.example:5432"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "DbPw!1"}},
                  {{"type": "basic-auth", "username": "bob", "urls": ["https://bob911.example:5432"], "password": {{"value": ["bad"]}}}},
                  {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                    {{"label": "dbEngine", "fieldType": "string", "value": "PostgreSQL"}}
                  ]}}
                ]
              }},
              {{
                "id": "f912-refused-str-urls",
                "title": "Refused Secondary String URLs",
                "scope": {{"urls": ["https://alice912.example", "https://bob912.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://alice912.example"]}},
                  {{"type": "basic-auth", "username": "bob", "urls": "https://bob912.example", "password": {{"value": ["bad"]}}}}
                ]
              }},
              {{
                "id": "f912-surviving-str-urls",
                "title": "Surviving Secondary String URLs",
                "scope": {{"urls": ["https://alice912b.example", "https://bob912b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://alice912b.example"]}},
                  {{"type": "basic-auth", "username": "bob", "urls": "https://bob912b.example", "password": "pwB"}}
                ]
              }},
              {{
                "id": "f912-early-refused-str-urls",
                "title": "Early Refused Secondary String URLs",
                "scope": {{"urls": ["https://alice912c.example", "https://bob912c.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://alice912c.example"]}},
                  {{"type": "basic-auth", "username": "bob", "urls": "https://bob912c.example", "password": "pwB", "rpId": "r55-12.example", "credentialId": "YWJj", "userHandle": "YQ", "key": "{key12}"}}
                ]
              }},
              {{
                "id": "f913-root-concealed",
                "title": "Unknown Root Concealed Field",
                "scope": {{"urls": ["https://f913a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor", "fieldType": "concealed-string", "value": "backup913"}}
                ]
              }},
              {{
                "id": "f913-root-totp",
                "title": "Unknown Root TOTP Field",
                "scope": {{"urls": ["https://f913b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-otp", "fieldType": "totp", "value": "{totp_uri}"}}
                ]
              }},
              {{
                "id": "f913-root-damaged-concealed",
                "title": "Unknown Root Damaged Concealed",
                "scope": {{"urls": ["https://f913c.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-dmg", "fieldType": "concealed-string", "value": {{"nested": "secret913"}}}}
                ]
              }},
              {{
                "id": "f916-untitled-split",
                "title": "",
                "scope": {{"urls": ["https://bob916.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "", "password": "PrimaryOnlyPw!1"}},
                  {{"type": "basic-auth", "username": "bob", "password": "BobSplitPw!2", "urls": ["https://bob916.example"]}},
                  {{"type": "totp", "username": "bob", "secret": "JBSWY3DPEHPK3PXP"}},
                  {{"type": "passkey", "credentialId": "{cid16}", "rpId": "bob916.example", "userName": "bob", "userHandle": "Ym9i", "key": "{key16}"}}
                ]
              }},
              {{
                "id": "f917-mixed-totp-first",
                "title": "Mixed OTP TOTP First",
                "scope": {{"urls": ["https://f917a.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "totp", "secret": "{totp_uri}\n{mig_uri}", "digits": 6}}
                ]
              }},
              {{
                "id": "f917-mixed-mig-first",
                "title": "Mixed OTP Migration First",
                "scope": {{"urls": ["https://f917b.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "totp", "secret": "{mig_uri}\n{totp_uri}", "digits": 6}}
                ]
              }},
              {{
                "id": "f918-empty-string-hint",
                "title": "Unknown Empty String With Hint",
                "scope": {{"urls": ["https://f918.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-empty", "auth": {{"fieldType": "string", "value": "", "hint": "optional"}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r55.cxf", doc.as_bytes()).unwrap();

    // `F910` + `B2`: Single-passkey HMAC alias conflict is refused atomically (no item emitted,
    // warning recorded), while healthy companions B stay healthy with empty HMAC (`B1`).
    assert!(prev.items.iter().all(|i| i.source_id != "f910-alias-conflict-a"));
    assert!(prev.items.iter().all(|i| i.source_id != "f910-nouv-conflict-a"));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("conflicting_hmac_secret")));
    let f910_b = prev.items.iter().find(|i| i.source_id == "f910-healthy-b").unwrap();
    assert!(!f910_b.has_damaged_credentials, "Healthy companion B MUST stay healthy (`F910`)");
    assert!(f910_b.passkeys[0].hmac_secret.is_empty());
    let f910_nb = prev.items.iter().find(|i| i.source_id == "f910-nouv-healthy-b").unwrap();
    assert!(!f910_nb.has_damaged_credentials);
    assert!(f910_nb.passkeys[0].hmac_secret.is_empty());

    // `F911` + `B2`: Refused secondary Bob marks Database damaged without losing Database item.
    let f911 = prev.items.iter().find(|i| i.source_id == "f911-db-refused-bob").unwrap();
    assert_eq!(f911.item_kind, "database");
    assert!(f911.has_damaged_credentials);

    // `F912` + `B2`: Malformed single-string `urls` on secondary marks item damaged & warns `invalid_url_scope`.
    for sid in ["f912-refused-str-urls", "f912-surviving-str-urls", "f912-early-refused-str-urls"] {
        let it = prev.items.iter().find(|i| i.source_id == sid).unwrap();
        assert!(it.has_damaged_credentials, "{sid} MUST mark damaged");
    }

    // `B3`: Unknown `vendor*` credentials are skipped atomically with zero plaintext leak & damaged flag.
    for sid in ["f913-root-concealed", "f913-root-totp", "f913-root-damaged-concealed", "f918-empty-string-hint"] {
        let it = prev.items.iter().find(|i| i.source_id == sid).unwrap();
        assert!(it.has_damaged_credentials, "{sid} MUST mark damaged (`B3`)");
        assert!(it.sections.iter().flat_map(|s| &s.fields).all(|f| f.value != "backup913" && f.value != "secret913" && f.field_type != "otp"));
    }

    // An unnamed primary still keeps the password, TOTP and protected Additional Login 2.
    // Bob's explicitly named passkey stays separate from the primary password.
    let f916 = prev.items.iter().find(|i| i.source_id == "f916-untitled-split").unwrap();
    assert_eq!(f916.password, "PrimaryOnlyPw!1");
    assert_eq!(f916.domains, vec!["bob916.example".to_string()]);
    assert!(!f916.totp_secret.is_empty());
    assert!(f916.passkeys.is_empty());
    let bob916 = prev.items.iter().find(|i| i.passkeys.iter().any(|p| p.credential_id == cid16)).unwrap();
    assert_eq!(bob916.username, "bob");
    assert!(bob916.password.is_empty() && bob916.totp_secret.is_empty());
    assert!(f916.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "BobSplitPw!2"));

    // `F917`: Mixed `[otpauth://totp/, otpauth-migration://]` with agreeing `digits: 6` expands identically in BOTH orders!
    for sid in ["f917-mixed-totp-first", "f917-mixed-mig-first"] {
        let it = prev.items.iter().find(|i| i.source_id == sid).unwrap();
        assert!(!it.has_damaged_credentials, "{sid} with agreeing outer digits MUST stay healthy (`F917`)");
        let otp_count = it.sections.iter().flat_map(|s| &s.fields).filter(|f| f.field_type == "otp").count();
        assert_eq!(otp_count, 2, "{sid} MUST expand both TOTP and migration entries into canonical otp fields (`F917`)");
    }

    // `F914` + `B2`: Duplicate passkeys with conflicting usernames (`bob` vs `carol`) are poisoned & refused
    // atomically in BOTH input orders: zero passkeys kept, zero recovery codes leaked, item marked damaged!
    for (label, first_u, first_rec, second_u, second_rec) in [
        ("bob-first", "bob", "BOB-REC-914", "carol", "CAROL-REC-914"),
        ("carol-first", "carol", "CAROL-REC-914", "bob", "BOB-REC-914"),
    ] {
        let doc14 = format!(
            r#"{{
              "header": {{"version": {{"major": 1, "minor": 0}}, "exporter": "Test", "timestamp": 1765900955}},
              "accounts": [{{
                "id": "acct-r55-14",
                "userName": "Personal",
                "items": [{{
                  "id": "f914-{label}",
                  "title": "Shared RP Conflicting Passkey Users",
                  "scope": {{"urls": ["https://alice914.example", "https://shared914.example"]}},
                  "credentials": [
                    {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://alice914.example"]}},
                    {{"type": "basic-auth", "username": "bob", "password": "pwB", "urls": ["https://shared914.example"]}},
                    {{"type": "basic-auth", "username": "carol", "password": "pwC", "urls": ["https://shared914.example"]}},
                    {{"type": "passkey", "credentialId": "{cid14}", "rpId": "shared914.example", "userName": "{first_u}", "userHandle": "YQ", "key": "{key14}", "recoveryCode": "{first_rec}"}},
                    {{"type": "passkey", "credentialId": "{cid14}", "rpId": "shared914.example", "userName": "{second_u}", "userHandle": "YQ", "key": "{key14}", "recoveryCode": "{second_rec}"}}
                  ]
                }}]
              }}]
            }}"#
        );
        let p14 = reg.parse_for_provider("cxf", "r55-14.cxf", doc14.as_bytes()).unwrap();
        assert_eq!(p14.items.len(), 1);
        let item = &p14.items[0];
        assert!(item.passkeys.is_empty(), "{label}: Conflicting duplicate passkey MUST be refused atomically (`B2`)");
        assert!(item.has_damaged_credentials);
        assert!(
            item.sections.iter().flat_map(|s| &s.fields).all(|f| f.value != "CAROL-REC-914" && f.value != "BOB-REC-914"),
            "{label}: Poisoned passkey recovery codes MUST NOT survive (`B2`)"
        );
    }

    // `F915` + `B1` + `B2`: Item A's conflicting duplicate UV passkey is refused atomically (no item emitted);
    // Items B and C convert independently and stay healthy in BOTH orders!
    for (label, first_uv, second_uv) in [("xy", &uv_x, &uv_y), ("yx", &uv_y, &uv_x)] {
        let doc15 = format!(
            r#"{{
              "header": {{"version": {{"major": 1, "minor": 0}}, "exporter": "Test", "timestamp": 1765900955}},
              "accounts": [{{
                "id": "acct-r55-15",
                "userName": "Personal",
                "items": [
                  {{
                    "id": "f915-a-{label}",
                    "title": "Item A",
                    "scope": {{"urls": ["https://r55-15.example"]}},
                    "credentials": [
                      {{"type": "passkey", "credentialId": "{cid15}", "rpId": "r55-15.example", "userName": "alice", "userHandle": "YQ", "key": "{key15}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{first_uv}"}}}}}},
                      {{"type": "passkey", "credentialId": "{cid15}", "rpId": "r55-15.example", "userName": "alice", "userHandle": "YQ", "key": "{key15}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{second_uv}"}}}}}}
                    ]
                  }},
                  {{
                    "id": "f915-b-{label}",
                    "title": "Item B",
                    "scope": {{"urls": ["https://r55-15.example"]}},
                    "credentials": [
                      {{"type": "passkey", "credentialId": "{cid15}", "rpId": "r55-15.example", "userName": "alice", "userHandle": "YQ", "key": "{key15}", "fido2Extensions": {{"hmacSecret": {{"credWithUV": "{uv_x}"}}}}}}
                    ]
                  }},
                  {{
                    "id": "f915-c-{label}",
                    "title": "Item C",
                    "scope": {{"urls": ["https://r55-15.example"]}},
                    "credentials": [
                      {{"type": "passkey", "credentialId": "{cid15}", "rpId": "r55-15.example", "userName": "alice", "userHandle": "YQ", "key": "{key15}"}}
                    ]
                  }}
                ]
              }}]
            }}"#
        );
        let p15 = reg.parse_for_provider("cxf", "r55-15.cxf", doc15.as_bytes()).unwrap();
        assert!(p15.items.iter().all(|i| i.source_id != format!("f915-a-{label}")));
        let b = p15.items.iter().find(|i| i.source_id == format!("f915-b-{label}")).unwrap();
        let c = p15.items.iter().find(|i| i.source_id == format!("f915-c-{label}")).unwrap();
        assert!(!b.has_damaged_credentials);
        assert!(!c.has_damaged_credentials);
        assert!(c.passkeys[0].hmac_secret.is_empty());
    }
}

#[test]
fn r56_schemeless_db_host_api_pk_isolation_nested_url_creds_conflicted_bucket_cross_user_and_unnameable_warn() {
    let reg = MigrationRegistry::default();
    let db_meta_id = base64url_encode(b"keyfold.meta.database");
    let pk21_k1 = keyfold_crypto::create_passkey_credential("r56-21.example", true).unwrap();
    let cid21_k1 = base64url_encode(&pk21_k1.credential_id);
    let key21_k1 = base64url_encode(pk21_k1.private_key_pkcs8.as_der());
    let pk21_k2 = keyfold_crypto::create_passkey_credential("r56-21.example", true).unwrap();
    let cid21_k2 = base64url_encode(&pk21_k2.credential_id);
    let key21_k2 = base64url_encode(pk21_k2.private_key_pkcs8.as_der());

    let pk23_k1 = keyfold_crypto::create_passkey_credential("shared923.example", true).unwrap();
    let cid23_k1 = base64url_encode(&pk23_k1.credential_id);
    let key23_k1 = base64url_encode(pk23_k1.private_key_pkcs8.as_der());
    let pk23_k2 = keyfold_crypto::create_passkey_credential("shared923.example", true).unwrap();
    let cid23_k2 = base64url_encode(&pk23_k2.credential_id);
    let key23_k2 = base64url_encode(pk23_k2.private_key_pkcs8.as_der());

    let pk24 = keyfold_crypto::create_passkey_credential("r56-24.example", true).unwrap();
    let cid24 = base64url_encode(&pk24.credential_id);
    let key24 = base64url_encode(pk24.private_key_pkcs8.as_der());

    let doc = format!(
        r#"{{
          "header": {{"version": {{"major": 1, "minor": 0}}, "exporter": "Test", "timestamp": 1765900956}},
          "accounts": [{{
            "id": "acct-r56",
            "userName": "Personal",
            "items": [
              {{
                "id": "f920-schemeless-db",
                "title": "DB With Schemeless At Scope",
                "scope": {{"urls": ["bob@db920.example:5432"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "DbPw!1"}},
                  {{"type": "basic-auth", "username": "bob", "urls": ["https://db920.example:5432"], "password": {{"value": ["bad"]}}}},
                  {{"type": "custom-fields", "id": "{db_meta_id}", "label": "Keyfold Database", "fields": [
                    {{"label": "dbEngine", "fieldType": "string", "value": "PostgreSQL"}}
                  ]}}
                ]
              }},
              {{
                "id": "f921-api-mixed-pk",
                "title": "API Key With Conflicted And Alice Passkeys",
                "scope": {{"urls": ["https://r56-21.example"]}},
                "credentials": [
                  {{"type": "api-key", "key": "ak-secret-921"}},
                  {{"type": "passkey", "credentialId": "{cid21_k1}", "rpId": "r56-21.example", "userName": "bob", "userHandle": "YQ", "key": "{key21_k1}", "recoveryCode": "BOB-REC-921"}},
                  {{"type": "passkey", "credentialId": "{cid21_k1}", "rpId": "r56-21.example", "userName": "carol", "userHandle": "YQ", "key": "{key21_k1}", "recoveryCode": "CAROL-REC-921"}},
                  {{"type": "passkey", "credentialId": "{cid21_k2}", "rpId": "r56-21.example", "userName": "alice", "userHandle": "Yg", "key": "{key21_k2}"}}
                ]
              }},
              {{
                "id": "f922-nested-url-creds",
                "title": "Unknown Nested URL Credentials",
                "scope": {{"urls": ["https://f922.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-url-a", "fieldType": "url", "value": {{"value": "https://alice:pw922a@db.example"}}}},
                  {{"type": "vendor-url-b", "fieldType": "url", "value": {{"value": "https://alice:pw922b@db.example"}}, "hint": "prod"}},
                  {{"type": "vendor-url-plain", "fieldType": "url", "value": {{"value": "https://plain922.example"}}}}
                ]
              }},
              {{
                "id": "f923-source-1",
                "title": "Conflicted Plus Unnamed Passkeys",
                "scope": {{"urls": ["https://alice923.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pwA", "urls": ["https://alice923.example"]}},
                  {{"type": "passkey", "credentialId": "{cid23_k1}", "rpId": "shared923.example", "userName": "bob", "userHandle": "YQ", "key": "{key23_k1}", "recoveryCode": "BOB-REC-923"}},
                  {{"type": "passkey", "credentialId": "{cid23_k1}", "rpId": "shared923.example", "userName": "carol", "userHandle": "YQ", "key": "{key23_k1}", "recoveryCode": "CAROL-REC-923"}},
                  {{"type": "passkey", "credentialId": "{cid23_k2}", "rpId": "shared923.example", "userName": "", "userHandle": "Yg", "key": "{key23_k2}"}}
                ]
              }},
              {{
                "id": "f923-source-2",
                "title": "Dave Passkey Backfill Source",
                "scope": {{"urls": ["https://shared923.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid23_k2}", "rpId": "shared923.example", "userName": "dave", "userHandle": "Yg", "key": "{key23_k2}"}}
                ]
              }},
              {{
                "id": "f924-item-a",
                "title": "Cross Item PK User A",
                "scope": {{"urls": ["https://r56-24.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid24}", "rpId": "r56-24.example", "userName": "bob", "userHandle": "YQ", "key": "{key24}"}}
                ]
              }},
              {{
                "id": "f924-item-b",
                "title": "Cross Item PK User B",
                "scope": {{"urls": ["https://r56-24.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid24}", "rpId": "r56-24.example", "userName": "carol", "userHandle": "YQ", "key": "{key24}"}}
                ]
              }},
              {{
                "id": "f924-item-c",
                "title": "Cross Item PK Unnamed C",
                "scope": {{"urls": ["https://r56-24.example"]}},
                "credentials": [
                  {{"type": "passkey", "credentialId": "{cid24}", "rpId": "r56-24.example", "userName": "", "userHandle": "YQ", "key": "{key24}"}}
                ]
              }},
              {{
                "id": "f925-unnameable-primary",
                "title": "",
                "scope": {{"urls": ["https://bob925.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "", "password": "LostPrimaryPw!925"}},
                  {{"type": "basic-auth", "username": "bob", "password": "BobPw!925", "urls": ["https://bob925.example"]}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r56.cxf", doc.as_bytes()).unwrap();

    // `F920` + `B2`: Damaged secondary Bob rolls back cleanly and marks Database damaged.
    let f920 = prev.items.iter().find(|i| i.source_id == "f920-schemeless-db").unwrap();
    assert_eq!(f920.item_kind, "database");
    assert!(f920.has_damaged_credentials);

    // `F921` + `B2`: Mixed `api-key` + conflicted K1 + Alice K2 -> K1 is poisoned/dropped (ZERO BOB/CAROL
    // recovery codes anywhere!), Alice K2 splits into standalone Passkey Login, primary stays `apiCredential`!
    let f921_primary = prev.items.iter().find(|i| i.source_id == "f921-api-mixed-pk").unwrap();
    assert_eq!(f921_primary.item_kind, "apiCredential");
    assert_eq!(f921_primary.password, "ak-secret-921");
    assert!(f921_primary.passkeys.is_empty());
    assert!(f921_primary.has_damaged_credentials);
    let f921_alice = prev.items.iter().find(|i| i.source_id == "f921-api-mixed-pk:r56-21.example:alice").unwrap();
    assert_eq!(f921_alice.passkeys.len(), 1);
    assert_eq!(f921_alice.passkeys[0].credential_id, cid21_k2);
    let ser56 = prev.to_json_string();
    assert!(!ser56.contains("BOB-REC-921") && !ser56.contains("CAROL-REC-921"), "Poisoned K1 recovery codes MUST NOT survive (`B2`)");

    // `F922` + `B3`: Unrecognized `vendor-url-*` credentials are skipped atomically with ZERO plaintext leak!
    let f922 = prev.items.iter().find(|i| i.source_id == "f922-nested-url-creds").unwrap();
    assert!(f922.has_damaged_credentials);
    assert!(!ser56.contains("pw922a") && !ser56.contains("pw922b"));

    // `F923` + `B1` + `B2`: Conflicted K1 is poisoned/dropped; unnamed K2 isolates cleanly without cross-item backfill!
    assert!(!ser56.contains("BOB-REC-923") && !ser56.contains("CAROL-REC-923"));
    let f923_k2 = prev.items.iter().find(|i| i.source_id.starts_with("f923-source-1:") && i.passkeys.iter().any(|p| p.credential_id == cid23_k2)).unwrap();
    assert!(f923_k2.username.is_empty(), "B1: No cross-item username backfill onto K2");
    assert!(prev.items.iter().all(|i| i.passkeys.iter().all(|p| p.credential_id != cid23_k1)));

    // `F924` + `B1`: Cross-item CXF items convert independently.
    let f924_a = prev.items.iter().find(|i| i.source_id == "f924-item-a").unwrap();
    let f924_b = prev.items.iter().find(|i| i.source_id == "f924-item-b").unwrap();
    let f924_c = prev.items.iter().find(|i| i.source_id == "f924-item-c").unwrap();
    assert_eq!(f924_a.username, "bob");
    assert_eq!(f924_b.username, "carol");
    assert_eq!(f924_c.username, "");

    // `F925` + `B2`: Untitled item keeps primary password `LostPrimaryPw!925` & Bob in `Additional Login 2`!
    let f925 = prev.items.iter().find(|i| i.source_id == "f925-unnameable-primary").unwrap();
    assert_eq!(f925.password, "LostPrimaryPw!925");
    assert!(f925.sections.iter().flat_map(|s| &s.fields).any(|f| f.value == "BobPw!925"));
}

#[test]
fn r57_b1_b2_b3_and_small_fixes() {
    let reg = MigrationRegistry::default();
    let pk_a = keyfold_crypto::create_passkey_credential("r57.example", true).unwrap();
    let pk_a_alt = keyfold_crypto::create_passkey_credential("r57.example", true).unwrap();
    let pk_alice = keyfold_crypto::create_passkey_credential("mix57.example", true).unwrap();
    let pk_bob = keyfold_crypto::create_passkey_credential("mix57.example", true).unwrap();
    let pk_dup = keyfold_crypto::create_passkey_credential("dup57.example", true).unwrap();
    let pk_hmac = keyfold_crypto::create_passkey_credential("hmac57.example", true).unwrap();

    let cid_a = base64url_encode(&pk_a.credential_id);
    let key_a = base64url_encode(pk_a.private_key_pkcs8.as_der());
    let key_a_alt = base64url_encode(pk_a_alt.private_key_pkcs8.as_der());
    let cid_alice = base64url_encode(&pk_alice.credential_id);
    let key_alice = base64url_encode(pk_alice.private_key_pkcs8.as_der());
    let cid_bob = base64url_encode(&pk_bob.credential_id);
    let key_bob = base64url_encode(pk_bob.private_key_pkcs8.as_der());
    let cid_dup = base64url_encode(&pk_dup.credential_id);
    let key_dup = base64url_encode(pk_dup.private_key_pkcs8.as_der());
    let cid_hmac = base64url_encode(&pk_hmac.credential_id);
    let key_hmac = base64url_encode(pk_hmac.private_key_pkcs8.as_der());

    let uv1 = base64url_encode(&[0x31; 32]);
    let uv2 = base64url_encode(&[0x32; 32]);

    // 1. B1 + B2 + B3 + F932:
    let doc = format!(
        r#"{{
          "version": {{"major": 1, "minor": 0}},
          "accounts": [{{
            "id": "acc-r57",
            "fullName": "Personal",
            "items": [
              {{
                "id": "b1-key-conflict-1",
                "title": "Cross Key 1",
                "credentials": [{{"type": "passkey", "credentialId": "{cid_a}", "rpId": "r57.example", "userName": "alice", "userHandle": "YQ", "key": "{key_a}"}}]
              }},
              {{
                "id": "b1-key-conflict-2",
                "title": "Cross Key 2",
                "credentials": [{{"type": "passkey", "credentialId": "{cid_a}", "rpId": "r57.example", "userName": "alice", "userHandle": "YQ", "key": "{key_a_alt}"}}]
              }},
              {{
                "id": "b2-api-multi-pk",
                "title": "API Key With Alice And Bob Passkeys",
                "scope": {{"urls": ["https://mix57.example"]}},
                "credentials": [
                  {{"type": "api-key", "key": "sk-live-57", "keyType": "Stripe"}},
                  {{"type": "passkey", "credentialId": "{cid_alice}", "rpId": "mix57.example", "userName": "alice", "userHandle": "YQ", "key": "{key_alice}"}},
                  {{"type": "passkey", "credentialId": "{cid_bob}", "rpId": "mix57.example", "userName": "bob", "userHandle": "Yg", "key": "{key_bob}"}}
                ]
              }},
              {{
                "id": "b2-dup-uh-conflict",
                "title": "Duplicate UserHandle Conflict",
                "scope": {{"urls": ["https://dup57.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid_dup}", "rpId": "dup57.example", "userName": "alice", "userHandle": "YQ", "key": "{key_dup}", "recoveryCode": "DUP-REC-1"}},
                  {{"type": "passkey", "credentialId": "{cid_dup}", "rpId": "dup57.example", "userName": "alice", "userHandle": "Yg", "key": "{key_dup}", "recoveryCode": "DUP-REC-2"}}
                ]
              }},
              {{
                "id": "b2-single-hmac-alias",
                "title": "Single HMAC Alias Conflict",
                "scope": {{"urls": ["https://hmac57.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "passkey", "credentialId": "{cid_hmac}", "rpId": "hmac57.example", "userName": "alice", "userHandle": "YQ", "key": "{key_hmac}", "fido2Extensions": {{"hmacCredentials": {{"credWithUV": "{uv1}", "credentialWithUV": "{uv2}"}}}}}}
                ]
              }},
              {{
                "id": "b3-vendor-pk-leak",
                "title": "Vendor Passkey Leak Blocked",
                "scope": {{"urls": ["https://b3.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw"}},
                  {{"type": "vendor-custom", "secret": "never-flatten-57", "rpId": "b3.example", "credentialId": "YWJj", "privateKey": "{key_a}"}}
                ]
              }},
              {{
                "id": "f932-deep-extra",
                "title": "Deep Extra Member",
                "scope": {{"urls": ["https://f932.example"]}},
                "credentials": [
                  {{"type": "basic-auth", "username": "alice", "password": "pw", "extraMeta": {{"a": {{"b": {{"c": {{"d": "too-deep-932"}}}}}}}}}}
                ]
              }}
            ]
          }}]
        }}"#
    );
    let prev = reg.parse_for_provider("cxf", "r57.cxf", doc.as_bytes()).unwrap();
    let ser = prev.to_json_string();

    // B1: Cross-item private-key conflict is STILL detected and marks BOTH items damaged!
    assert!(prev.summary.warnings.iter().any(|w| w.contains("conflicting_passkey_private_key")));
    let k1 = prev.items.iter().find(|i| i.source_id == "b1-key-conflict-1").unwrap();
    let k2 = prev.items.iter().find(|i| i.source_id == "b1-key-conflict-2").unwrap();
    assert!(k1.has_damaged_credentials && k2.has_damaged_credentials);

    // B2 (`F930`): Mixed `api-key` + Alice & Bob passkeys splits Alice & Bob into standalone Passkey Logins
    // while keeping primary as `apiCredential`!
    let api_prim = prev.items.iter().find(|i| i.source_id == "b2-api-multi-pk").unwrap();
    assert_eq!(api_prim.item_kind, "apiCredential");
    assert_eq!(api_prim.password, "sk-live-57");
    assert!(api_prim.passkeys.is_empty());
    let alice_pk = prev.items.iter().find(|i| i.source_id == "b2-api-multi-pk:mix57.example:alice").unwrap();
    let bob_pk = prev.items.iter().find(|i| i.source_id == "b2-api-multi-pk:mix57.example:bob").unwrap();
    assert_eq!(alice_pk.passkeys.len(), 1);
    assert_eq!(bob_pk.passkeys.len(), 1);

    // B2: Conflicting userHandle duplicate passkeys & conflicting single-passkey HMAC aliases are refused atomically!
    let dup_uh = prev.items.iter().find(|i| i.source_id == "b2-dup-uh-conflict").unwrap();
    assert!(dup_uh.passkeys.is_empty() && dup_uh.has_damaged_credentials);
    assert!(!ser.contains("DUP-REC-1") && !ser.contains("DUP-REC-2"));
    let single_hm = prev.items.iter().find(|i| i.source_id == "b2-single-hmac-alias").unwrap();
    assert!(single_hm.passkeys.is_empty() && single_hm.has_damaged_credentials);
    assert!(prev.summary.warnings.iter().any(|w| w.contains("conflicting_hmac_secret")));

    // B3: Unrecognized `vendor-custom` blocks passkey private key & never flattens fields!
    let b3_it = prev.items.iter().find(|i| i.source_id == "b3-vendor-pk-leak").unwrap();
    assert!(b3_it.has_damaged_credentials);
    assert!(!ser.contains("never-flatten-57"));
    assert!(prev.summary.warnings.iter().any(|w| w.contains("Vendor Passkey Leak Blocked:unrecognized_passkey_payload")));

    // F932: Unconsumed extra member truncated at depth >= 4 marks item damaged!
    let f932 = prev.items.iter().find(|i| i.source_id == "f932-deep-extra").unwrap();
    assert!(f932.has_damaged_credentials, "Depth-truncated extra member MUST mark item damaged (`F932`)");

    // 2. `F937`: Custom section `"Work"` with custom-labeled `address` fields exports standard CXF `address`
    //    credentials AND preserves section `"Work"` + custom labels across CXF roundtrip!
    let addr_item = MigratedVaultItem {
        source_id: "f937-addr".to_string(),
        source_vault: "Personal".to_string(),
        source_category: "Login".to_string(),
        item_kind: "login".to_string(),
        title: "Custom Addresses".to_string(),
        domains: vec!["shop57.example".to_string()],
        username: "alice".to_string(),
        password: "pw".to_string(),
        totp_secret: String::new(),
        notes: String::new(),
        is_favorite: false,
        dev_meta: MigratedDevMeta::default(),
        sections: vec![MigratedFieldSection {
            name: "Work".to_string(),
            fields: vec![
                MigratedExtraField {
                    field_type: "address".to_string(),
                    label: "Shipping Address".to_string(),
                    value: "123 Market St".to_string(),
                    region: "San Francisco".to_string(),
                    postal: "94105".to_string(),
                    ..Default::default()
                },
                MigratedExtraField {
                    field_type: "address".to_string(),
                    label: "Billing Address".to_string(),
                    value: "456 Broadway".to_string(),
                    region: "New York".to_string(),
                    postal: "10013".to_string(),
                    ..Default::default()
                },
            ],
        }],
        passkeys: Vec::new(),
        source_had_passkeys: false,
        has_damaged_credentials: false,
        has_passkey_conflict: false,
        rejected_passkey_checks: Vec::new(),
    };
    let exported_addr = providers::cxf::export_items_to_cxf_json("Keyfold", &[addr_item], 1_765_970_000);
    let exp_root = crate::json::parse_json(&exported_addr).unwrap();
    assert!(
        providers::cxf::audit_cxf_structure(&exp_root).is_strict(),
        "Exported custom-section addresses MUST remain strictly CXF-compliant (`F937`)"
    );
    assert!(exported_addr.contains("\"type\":\"address\""));
    let rt_addr = reg.parse_for_provider("cxf", "f937.cxf", exported_addr.as_bytes()).unwrap();
    let work_sec = rt_addr.items[0].sections.iter().find(|s| s.name == "Work").expect("Custom section `Work` MUST survive CXF roundtrip (`F937`)");
    assert!(work_sec.fields.iter().any(|f| f.label == "Shipping Address" && f.value.contains("123 Market St")));
    assert!(work_sec.fields.iter().any(|f| f.label == "Billing Address" && f.value.contains("456 Broadway")));

    // 3. `F940` + `B3`: Huge unknown wrapper key with 500 siblings skips in O(1) with a single
    //    bounded warning, and known wrapper with many siblings formats warnings via pre-truncated type!
    let huge_wrap_key = "W".repeat(256 * 1024);
    let mut siblings = String::new();
    for i in 0..500 {
        siblings.push_str(&format!(r#","k{i}":"v{i}""#));
    }
    let f940_doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{{"id":"i940","title":"Wrap940","credentials":[{{"basicAuthentication":{{"_0":{{"username":"u","password":"p"}},"extraOne":"v1"}}}},{{"{huge_wrap_key}":{{"_0":{{"k":"v"}}{siblings}}}}}]}}]}}]}}"#
    );
    let t940 = std::time::Instant::now();
    let p940 = reg.parse_for_provider("cxf", "f940.cxf", f940_doc.as_bytes()).unwrap();
    assert!(t940.elapsed().as_secs() < 5, "Huge wrapper key warning loop took too long (`F940`): {:?}", t940.elapsed());
    assert_eq!(p940.items.len(), 1);
    assert!(p940.summary.warnings.iter().any(|w| w.contains("extra_wrapper_member_basic-auth_extraOne")));
    assert!(p940.summary.warnings.iter().any(|w| w.starts_with("unsupported_credential_skipped:Wrap940:W") && w.len() < 256));
}

fn import_cxf_cases(items: &str) -> MigrationPreview {
    let doc = format!(
        r#"{{"version":{{"major":1,"minor":0}},"accounts":[{{"id":"a","items":[{items}]}}]}}"#
    );
    MigrationRegistry::default().parse_for_provider("cxf", "cases.cxf", doc.as_bytes()).unwrap()
}

#[test]
fn additional_login_fields_stay_protected_and_their_passkey_is_independent() {
    let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let bob = format!(
        r#"{{"type":"passkey","credentialId":"Yg","rpId":"site.example","userName":"bob",
        "userHandle":"Yg","key":"{}","recoveryCode":"bob-only"}}"#,
        base64url_encode(pk.private_key_pkcs8.as_der())
    );
    // A single account may use a different handle for its passkey.
    let hybrid = import_cxf_cases(&format!(r#"{{"title":"Alias","credentials":[
        {{"type":"basic-auth","username":"bob@site.example","password":"pw"}},{bob}]}}"#));
    assert_eq!(hybrid.items.len(), 1);
    assert_eq!(hybrid.items[0].passkeys.len(), 1);
    for primary in [r#""alice""#, r#"{"fieldType":"concealed-string","value":"alice"}"#, r#""BOB""#, r#""""#] {
        let preview = import_cxf_cases(&format!(r#"{{"id":"login","title":"Site",
            "scope":{{"urls":["https://site.example"]}},"credentials":[
              {{"type":"basic-auth","username":{primary},"password":"pw"}},
              {{"type":"basic-auth","username":"bob","password":"second",
                "urls":["https://other.example/path?query=1","https://two.example"]}},
              {bob}]}}"#));
        let main = &preview.items[0];
        assert!(main.passkeys.is_empty());
        assert_eq!(main.domains, ["site.example"]);
        let fields = fields_of(main);
        assert!(fields.contains(&("password", "Additional Login 2 Username", "bob")));
        assert!(fields.contains(&("password", "Additional Login 2 Password", "second")));
        assert!(fields.contains(&("password", "Additional Login 2 URL", "https://two.example")));
        assert!(fields.contains(&("password", "Original URL", "https://other.example/path?query=1")));
        assert!(!fields.iter().any(|(kind, _, val)| *kind == "url" || *val == "bob-only"));
        let split = &preview.items[1];
        assert_eq!(split.username, "bob");
        assert_eq!(split.passkeys.len(), 1);
        assert!(fields_of(split).iter().any(|(_, _, v)| *v == "bob-only"));
    }
}

#[test]
fn passkey_group_refusal_is_local_and_independent_of_copy_order() {
    let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    let copy = |user: &str, display: &str, extra: &str| format!(r#"{{
        "type":"passkey","credentialId":"YQ","rpId":"site.example","userName":"{user}",
        "userDisplayName":"{display}","userHandle":"YQ","key":"{key}","recoveryCode":"discard-me"{extra}}}"#);
    let aliases = format!(r#","fido2Extensions":{{"hmacCredentials":{{"credWithUV":"{}"}},"hmacSecret":"{}"}}"#,
        base64url_encode(&[1; 32]), base64url_encode(&[2; 32]));
    let valid = copy("alice", "A", "");
    let alias_conflict = copy("alice", "A", &aliases);
    let unnamed = copy("", "A", "");
    let other = copy("alice", "B", "");
    let cases = [
        vec![&valid, &alias_conflict], vec![&alias_conflict, &valid],
        vec![&unnamed, &valid, &other], vec![&unnamed, &other, &valid],
        vec![&other, &valid, &unnamed], vec![&valid, &other, &unnamed],
        vec![&valid, &unnamed, &other], vec![&other, &unnamed, &valid],
    ];
    for (i, group) in cases.into_iter().enumerate() {
        let copies = group.into_iter().map(String::as_str).collect::<Vec<_>>().join(",");
        let p = import_cxf_cases(&format!(r#"
            {{"title":"One","credentials":[{{"type":"basic-auth","username":"alice","password":"pw"}},{copies}]}},
            {{"title":"Two","credentials":[{valid}]}}"#));
        assert_eq!(p.items.len(), 2);
        assert!(p.items[0].has_damaged_credentials && p.items[0].passkeys.is_empty(), "case {i}");
        assert!(!fields_of(&p.items[0]).iter().any(|(_, _, v)| *v == "discard-me"));
        assert_eq!(p.items[1].passkeys.len(), 1);
        assert!(!p.items[1].has_damaged_credentials);
    }
}

#[test]
fn nested_editable_members_are_preserved_or_marked_damaged() {
    let p = import_cxf_cases(r#"{"title":"Note","credentials":[{"type":"custom-fields","fields":[
        {"label":"Info","value":{"fieldType":"string","value":"ok","recoveryCode":"backup"}},
        {"label":"Other","value":{"fieldType":"string","value":"kept","extra":1.25}}
    ]}]}"#);
    let fields = fields_of(&p.items[0]);
    assert!(fields.contains(&("text", "Info", "ok")));
    assert!(fields.contains(&("password", "Info.recoveryCode", "backup")));
    assert!(p.items[0].has_damaged_credentials);
}

#[test]
fn ssh_endpoint_ignores_only_the_isolated_passkeys_own_host() {
    let pk = keyfold_crypto::create_passkey_credential("other.example", true).unwrap();
    for urls in [r#""https://srv.example:2222""#, r#""https://other.example","https://srv.example:2222""#] {
        let p = import_cxf_cases(&format!(r#"{{"title":"Ssh","scope":{{"urls":[{urls}]}},
            "credentials":[{{"type":"ssh-key","publicKey":"ssh-ed25519 test"}},
              {{"type":"passkey","rpId":"other.example","credentialId":"YQ","userHandle":"YQ","key":"{}"}}]}}"#,
            base64url_encode(pk.private_key_pkcs8.as_der())));
        assert_eq!(p.items[0].item_kind, "server");
        assert_eq!(p.items[0].dev_meta.host, "srv.example");
        assert_eq!(p.items[0].dev_meta.port, "2222");
        assert!(p.items[0].domains.is_empty());
        assert_eq!(p.items[1].passkeys.len(), 1);
    }
}

#[test]
fn structured_address_keeps_its_custom_label_on_roundtrip() {
    for name in ["Address", "Address 2"] {
        let mut item = MigratedVaultItem::default();
        item.item_kind = "login".into();
        item.title = "Addresses".into();
        item.password = "pw".into();
        item.sections.push(MigratedFieldSection { name: name.into(), fields: vec![MigratedExtraField {
            field_type: "address".into(), label: "Billing".into(), value: "Market".into(),
            region: "SF".into(), postal: "94105".into(),
            ..Default::default()
        }] });
        let wire = providers::cxf::export_items_to_cxf_json("Keyfold", &[item], 1_765_970_000);
        assert!(providers::cxf::audit_cxf_structure(&json::parse_json(&wire).unwrap()).is_strict());
        let p = MigrationRegistry::default().parse_for_provider("cxf", "addr.cxf", wire.as_bytes()).unwrap();
        let fields = fields_of(&p.items[0]);
        assert!(fields.contains(&("address", "Address", "Market")));
        assert!(p.items[0].sections.iter().any(|s| s.name == name && s.fields.iter()
            .any(|f| f.label == "Billing" && f.value == "Market, SF, 94105")));
    }
}

#[test]
fn valid_passkey_rps_can_be_stored_without_autofill_domains() {
    let rp = "xn--bcher-kva.de";
    let pk = keyfold_crypto::create_passkey_credential(rp, true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    for (title, user, extra) in [
        ("Site", "alice", ""),
        ("", "", ""),
        ("Note", "alice", r#"{"type":"note","content":"hello"},"#),
        ("Different site", "alice", r#"{"type":"basic-auth","username":"bob","password":"pw","urls":["https://site.example"]},"#),
    ] {
        let p = import_cxf_cases(&format!(r#"{{"title":"{title}","credentials":[{extra}
            {{"type":"passkey","rpId":"{rp}","credentialId":"YQ","userHandle":"YQ","userName":"{user}","key":"{key}"}}]}}"#));
        let holder = p.items.iter().find(|i| !i.passkeys.is_empty()).expect("passkey is preserved");
        assert_eq!(holder.passkeys[0].rp_id, rp);
        assert!(holder.domains.is_empty());
        assert!(!holder.title.is_empty());
    }
}

#[test]
fn endpoint_port_conflict_is_preserved_when_host_is_filled_from_scope() {
    for (kind, label) in [("server", "Server URL"), ("database", "Database URL")] {
        let id = base64url_encode(format!("keyfold.meta.{kind}").as_bytes());
        for own_port in ["22", "2222"] {
            let p = import_cxf_cases(&format!(r#"{{"title":"Test","scope":{{"urls":["https://srv.example:2222"]}},
                "credentials":[{{"type":"custom-fields","id":"{id}","fields":[
                    {{"fieldType":"string","label":"Port","value":"{own_port}"}}]}}]}}"#));
            let item = &p.items[0];
            assert_eq!(item.item_kind, kind);
            assert_eq!(item.dev_meta.host, "srv.example");
            assert_eq!(item.dev_meta.port, own_port);
            assert_eq!(fields_of(item).contains(&("url", label, "https://srv.example:2222")), own_port == "22");
        }
    }
}

#[test]
fn malformed_secondary_scope_does_not_change_primary_passkey_ownership() {
    let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    for (primary, extra, attached, damaged) in [
        ("", r#"["https://other.example"]"#, true, false),
        ("", r#"["https://other.example",7]"#, true, true),
        ("", r#""malformed""#, true, true),
        (r#","urls":[7]"#, "[]", false, true),
    ] {
        let p = import_cxf_cases(&format!(r#"{{"title":"Site","credentials":[
            {{"type":"basic-auth","username":"alice","password":"pw"{primary}}},
            {{"type":"basic-auth","username":"bob","password":"pw2","urls":{extra}}},
            {{"type":"passkey","rpId":"site.example","userName":"alice","credentialId":"YQ",
               "userHandle":"YQ","key":"{key}","recoveryCode":"alice-only"}}]}}"#));
        let a = &p.items[0];
        assert_eq!(a.has_damaged_credentials, damaged);
        assert_eq!(!a.passkeys.is_empty(), attached);
        assert_eq!(fields_of(a).iter().any(|(_, _, v)| *v == "alice-only"), attached);
        assert!(a.domains.is_empty());
    }
}

#[test]
fn missing_handle_does_not_hide_hmac_alias_conflict_on_a_duplicate() {
    let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    let good = format!(r#"{{"type":"passkey","rpId":"site.example","credentialId":"YQ","key":"{key}",
        "userHandle":"YQ","recoveryCode":"good-copy"}}"#);
    for (alias, refuse) in [("Yg", true), ("YQ", false)] {
        let bad = format!(r#"{{"type":"passkey","rpId":"site.example","credentialId":"YQ","key":"{key}",
            "recoveryCode":"bad-copy","fido2Extensions":{{"hmacCredentials":{{"credWithUV":"YQ"}},"hmacSecret":"{alias}"}}}}"#);
        for copies in [format!("{good},{bad}"), format!("{bad},{good}")] {
            let p = import_cxf_cases(&format!(r#"{{"title":"Site","credentials":[
                {{"type":"basic-auth","username":"alice","password":"pw"}},{copies}]}}"#));
            let row = &p.items[0];
            assert!(row.has_damaged_credentials);
            assert_eq!(row.passkeys.is_empty(), refuse);
            assert_eq!(fields_of(row).iter().any(|(_, _, v)| *v == "good-copy"), !refuse);
            assert!(!fields_of(row).iter().any(|(_, _, v)| *v == "bad-copy"));
        }
    }
}

#[test]
fn split_passkey_does_not_consume_explicit_server_or_database_ports() {
    let pk = keyfold_crypto::create_passkey_credential("srv.example", true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    for (kind, label) in [("server", "Server URL"), ("database", "Database URL")] {
        let id = base64url_encode(format!("keyfold.meta.{kind}").as_bytes());
        for (host, port) in [("srv.example", "22"), ("srv.example", "2222"),
            ("https://srv.example/", "22"), ("https://srv.example/", "2222"), ("SRV.EXAMPLE:22", "22"),
            ("//srv.example", "22"), ("//srv.example", "2222")] {
            let p = import_cxf_cases(&format!(r#"{{"title":"Test","scope":{{"urls":["https://srv.example:2222"]}},
                "credentials":[{{"type":"custom-fields","id":"{id}","fields":[
                    {{"fieldType":"string","label":"Host","value":"{host}"}},
                    {{"fieldType":"string","label":"Port","value":"{port}"}}]}},
                    {{"type":"passkey","rpId":"srv.example","credentialId":"YQ","key":"{key}","userHandle":"YQ"}}
                ]}}"#));
            let row = &p.items[0];
            assert_eq!(row.item_kind, kind);
            assert_eq!(row.dev_meta.host, host);
            assert_eq!(row.dev_meta.port, port);
            assert_eq!(fields_of(row).contains(&("url", label, "https://srv.example:2222")), port == "22");
            assert_eq!(p.items[1].passkeys.len(), 1);
            assert_eq!(p.items[1].domains, ["srv.example"]);
        }
    }
}

#[test]
fn rejected_copy_can_contradict_but_never_complete_an_accepted_passkey() {
    let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    let copy = |metadata: &str| format!(r#"{{"type":"passkey","rpId":"site.example","credentialId":"YQ","key":"{key}",{metadata}}}"#);
    let good = copy(r#""userHandle":"YQ","userName":"alice","fido2Extensions":{"hmacSecret":"YQ"}"#);
    for (bad, refuse) in [
        (r#""userName":"alice","fido2Extensions":{"hmacSecret":"Yg"}"#, true),
        (r#""userName":"bob""#, true),
        (r#""userHandle":"Yg","userName":42"#, true),
        (r#""userName":"alice","userDisplayName":"do not copy","fido2Extensions":{"hmacCredentials":{"credWithoutUV":"Yg"}}"#, false),
    ] {
        let bad = copy(bad);
        for copies in [format!("{good},{bad}"), format!("{bad},{good}")] {
            let p = import_cxf_cases(&format!(r#"{{"title":"Site","credentials":[
                {{"type":"basic-auth","username":"alice","password":"pw"}},{copies}]}}"#));
            let row = &p.items[0];
            assert!(row.has_damaged_credentials);
            assert_eq!(row.passkeys.is_empty(), refuse);
            if !refuse {
                assert!(row.passkeys[0].user_display_name.is_empty());
                assert!(row.passkeys[0].hmac_secret == "YQ");
            }
        }
    }
}

#[test]
fn one_readable_username_alias_can_contradict_but_not_repair_a_copy() {
    let pk = keyfold_crypto::create_passkey_credential("site.example", true).unwrap();
    let key = base64url_encode(pk.private_key_pkcs8.as_der());
    let copy = |name: &str| format!(r#"{{"type":"passkey","rpId":"site.example","credentialId":"YQ",
        "userHandle":"YQ","key":"{key}",{name}}}"#);
    let good = copy(r#""userName":"alice","recoveryCode":"only-on-good""#);
    for (names, conflict) in [
        (r#""username":"bob","userName":42"#, true),
        (r#""username":false,"user_name":"bob""#, true),
        (r#""username":"alice","userName":42"#, false),
        (r#""username":"alice","userName":"bob""#, false),
    ] {
        let bad = copy(&format!(r#"{names},"recoveryCode":"only-on-bad""#));
        for pair in [format!("{bad},{good}"), format!("{good},{bad}")] {
            let p = import_cxf_cases(&format!(r#"{{"title":"Site","credentials":[
                {{"type":"basic-auth","username":"alice","password":"pw"}},{pair}]}}"#));
            let row = &p.items[0];
            assert!(row.has_damaged_credentials);
            assert_eq!(row.passkeys.is_empty(), conflict);
            assert_eq!(fields_of(row).iter().any(|(_, _, v)| *v == "only-on-good"), !conflict);
            assert!(!fields_of(row).iter().any(|(_, _, v)| *v == "only-on-bad"));
        }
    }
}

#[test]
fn round125_oversized_1pux_export_reports_a_capacity_limit() {
    let archive = build_deflated_zip("export.data", &[3, 0], crate::zip_inflate::MAX_INFLATED_BYTES + 1);
    let error = MigrationRegistry::default().parse_for_provider("onepassword", "large.1pux", &archive).unwrap_err();
    assert_eq!(error, MigrationError::InputTooLarge);
}
