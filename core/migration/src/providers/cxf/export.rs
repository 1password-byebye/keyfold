//! FIDO CXF v1 exporter (Keyfold -> CXF v1 JSON for CXP / interop).

use crate::MAX_MIGRATION_ITEMS;
use crate::MigratedDevMeta;
use crate::MigratedExtraField;
use crate::MigratedFieldSection;
use crate::MigratedPasskey;
use crate::MigratedVaultItem;
use crate::MigrationError;
use crate::base64url_encode;
use crate::json::JsonValue;
use crate::json::jstr;
use crate::json::obj;
use crate::json::parse_json;
use keyfold_crypto::COSE_ALG_ES256;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

pub(super) const KEYFOLD_EXPORTER_RP: &str = "app.keyfold";
use super::fields::{encode_cxf_binary_id, infer_ssh_key_type, is_structured_address_section, keep_address_text};
use super::passkey::{split_hmac_pair};
use crate::providers::urls::url_has_embedded_userinfo;

/// Serializes Keyfold items (including Passkeys, Passwords, TOTP, SSH Keys, API Keys,
/// Secure Notes, and Custom Fields) into a standards-compliant FIDO CXF v1 JSON document.
///
/// Security boundary: FIDO CXF v1 is an unencrypted interchange payload by specification
/// (transport encryption is provided by OS CXP when available). Callers writing `.cxf` files
/// MUST require explicit user plaintext-risk confirmation and never persist exports inside
/// Keyfold's vault directory or automatic caches.
pub fn export_items_to_cxf_json(
    account_name: &str,
    items: &[MigratedVaultItem],
    timestamp_secs: i64,
) -> String {
    export_items_to_cxf_json_with_vault_notes(account_name, items, &BTreeMap::new(), timestamp_secs)
}

/// Stable vault metadata for FIDO CXF v1 export (`F523`), ensuring two offline-synced vaults
/// that share a display name remain distinct CXF collections with separate subtitles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CxfExportVaultMeta {
    pub id: String,
    pub name: String,
    pub notes: String,
}

/// Serializes Keyfold items AND per-vault notes (`collection.subtitle`) into FIDO CXF v1 JSON.
pub fn export_items_to_cxf_json_with_vault_notes(
    account_name: &str,
    items: &[MigratedVaultItem],
    vault_notes: &BTreeMap<String, String>,
    timestamp_secs: i64,
) -> String {
    export_items_to_cxf_json_with_vaults(account_name, items, &[], &[], vault_notes, timestamp_secs)
}

/// Serializes Keyfold items grouped by stable vault identity (`item_vault_ids` + `vaults`, `F523`)
/// with backward-compatible fallback to `source_vault` display name + `legacy_vault_notes`.
pub fn export_items_to_cxf_json_with_vaults(
    account_name: &str,
    items: &[MigratedVaultItem],
    item_vault_ids: &[Option<&str>],
    vaults: &[CxfExportVaultMeta],
    legacy_vault_notes: &BTreeMap<String, String>,
    timestamp_secs: i64,
) -> String {
    let mut vaults_by_id: BTreeMap<&str, &CxfExportVaultMeta> = BTreeMap::new();
    for v in vaults {
        let vid = v.id.trim();
        if !vid.is_empty() {
            vaults_by_id.entry(vid).or_insert(v);
        }
    }
    struct ExportCollectionBucket {
        cxf_id_seed: String,
        title: String,
        subtitle: String,
        refs: Vec<JsonValue>,
    }
    // Keyed by `(0, vault_id)` for ID-backed vaults and `(1, vault_title)` for legacy name-only items.
    let mut collection_buckets: BTreeMap<(u8, String), ExportCollectionBucket> = BTreeMap::new();
    let mut cxf_items: Vec<JsonValue> = Vec::with_capacity(items.len());

    for (idx, item) in items.iter().enumerate() {
        let raw_item_id = if item.source_id.trim().is_empty() {
            format!("keyfold-item-{}-{idx}", item.title)
        } else {
            item.source_id.trim().to_string()
        };
        let item_id = encode_cxf_binary_id(&raw_item_id);

        let stable_vid = item_vault_ids
            .get(idx)
            .and_then(|opt| *opt)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(vid) = stable_vid {
            let bucket = collection_buckets
                .entry((0, vid.to_string()))
                .or_insert_with(|| {
                    let meta = vaults_by_id.get(vid).copied();
                    let title = meta
                        .map(|m| m.name.trim())
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            let s = item.source_vault.trim();
                            (!s.is_empty()).then_some(s)
                        })
                        .unwrap_or("Imported");
                    // When explicit `vaults` metadata is supplied for `vid`, respect its exact `notes`
                    // (including empty notes) so a same-named sibling vault's note never leaks across IDs (`F523`).
                    let subtitle = match meta {
                        Some(m) => m.notes.trim().to_string(),
                        None => legacy_vault_notes
                            .get(title)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_default(),
                    };
                    ExportCollectionBucket {
                        cxf_id_seed: format!("keyfold-collection-id:{vid}"),
                        title: title.to_string(),
                        subtitle,
                        refs: Vec::new(),
                    }
                });
            bucket.refs.push(obj(vec![("item", jstr(&item_id))]));
        } else {
            let vault_title = item.source_vault.trim();
            if !vault_title.is_empty() {
                let bucket = collection_buckets
                    .entry((1, vault_title.to_string()))
                    .or_insert_with(|| {
                        let subtitle = legacy_vault_notes
                            .get(vault_title)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_default();
                        ExportCollectionBucket {
                            cxf_id_seed: format!("keyfold-collection:{vault_title}"),
                            title: vault_title.to_string(),
                            subtitle,
                            refs: Vec::new(),
                        }
                    });
                bucket.refs.push(obj(vec![("item", jstr(&item_id))]));
            }
        }

        let mut credentials: Vec<JsonValue> = Vec::new();
        let mut urls: Vec<JsonValue> = Vec::new();
        let mut seen_urls: BTreeSet<String> = BTreeSet::new();
        for d in &item.domains {
            let trimmed = d.trim();
            if !trimmed.is_empty() {
                let url = if trimmed.contains("://") {
                    trimmed.to_string()
                } else {
                    format!("https://{trimmed}")
                };
                if seen_urls.insert(url.clone()) {
                    urls.push(jstr(&url));
                }
            }
        }

        let protected_primary_username: Option<&str> = if item.username.trim().is_empty() {
            item.sections
                .iter()
                .flat_map(|s| &s.fields)
                .find(|f| {
                    f.field_type == "password"
                        && f.is_primary_username
                        && !f.value.trim().is_empty()
                })
                .map(|f| f.value.as_str())
        } else {
            None
        };
        let mut exported_protected_primary_username = false;
        let mut skipped_protected_primary_username = false;

        match item.item_kind.as_str() {
            "login" => {
                // Always emit a `basic-auth` credential for non-passkey Login items (including
                // title-only or title+notes Logins, `F304`/`F322`) so roundtrip preserves Login kind.
                if !item.username.is_empty()
                    || protected_primary_username.is_some()
                    || !item.password.is_empty()
                    || item.passkeys.is_empty()
                {
                    let mut fields = vec![("type", jstr("basic-auth"))];
                    if !urls.is_empty() {
                        fields.push(("urls", JsonValue::Array(urls.clone())));
                    }
                    if !item.username.is_empty() {
                        fields.push((
                            "username",
                            obj(vec![
                                ("fieldType", jstr("string")),
                                ("value", jstr(&item.username)),
                            ]),
                        ));
                    } else if let Some(prot_user) = protected_primary_username {
                        fields.push((
                            "username",
                            obj(vec![
                                ("fieldType", jstr("concealed-string")),
                                ("value", jstr(prot_user)),
                            ]),
                        ));
                        exported_protected_primary_username = true;
                    }
                    if !item.password.is_empty() {
                        fields.push((
                            "password",
                            obj(vec![
                                ("fieldType", jstr("concealed-string")),
                                ("value", jstr(&item.password)),
                            ]),
                        ));
                    }
                    credentials.push(obj(fields));
                }

                for pk in &item.passkeys {
                    let mut pk_fields = vec![
                        ("type", jstr("passkey")),
                        ("credentialId", jstr(&pk.credential_id)),
                        ("rpId", jstr(&pk.rp_id)),
                        ("username", jstr(&pk.user_name)),
                        ("userDisplayName", jstr(&pk.user_display_name)),
                        ("userHandle", jstr(&pk.user_handle)),
                        ("key", jstr(&pk.private_key_pkcs8)),
                    ];
                    let (hmac_uv, hmac_no_uv) = split_hmac_pair(&pk.hmac_secret);
                    if !hmac_uv.is_empty() || !hmac_no_uv.is_empty() {
                        // `hmac-sha256` is the only algorithm identifier defined by CXF v1 (`Fido2HmacCredentialAlgorithm`).
                        let mut hmac_obj = vec![("algorithm", jstr("hmac-sha256"))];
                        if !hmac_uv.is_empty() {
                            hmac_obj.push(("credWithUV", jstr(&hmac_uv)));
                        }
                        if !hmac_no_uv.is_empty() {
                            hmac_obj.push(("credWithoutUV", jstr(&hmac_no_uv)));
                        }
                        pk_fields.push((
                            "fido2Extensions",
                            obj(vec![("hmacCredentials", obj(hmac_obj))]),
                        ));
                    }
                    credentials.push(obj(pk_fields));
                }
            }
            "apiCredential" => {
                let mut fields = vec![("type", jstr("api-key"))];
                if !item.password.is_empty() {
                    fields.push((
                        "key",
                        obj(vec![
                            ("fieldType", jstr("concealed-string")),
                            ("value", jstr(&item.password)),
                        ]),
                    ));
                }
                if !item.username.is_empty() {
                    fields.push((
                        "username",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&item.username)),
                        ]),
                    ));
                } else if let Some(prot_user) = protected_primary_username {
                    fields.push((
                        "username",
                        obj(vec![
                            ("fieldType", jstr("concealed-string")),
                            ("value", jstr(prot_user)),
                        ]),
                    ));
                    exported_protected_primary_username = true;
                }
                if !item.dev_meta.provider.is_empty() {
                    fields.push((
                        "keyType",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&item.dev_meta.provider)),
                        ]),
                    ));
                }
                if !item.dev_meta.endpoint.is_empty() {
                    fields.push((
                        "url",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&item.dev_meta.endpoint)),
                        ]),
                    ));
                }
                if !item.dev_meta.expires_at.is_empty() {
                    fields.push((
                        "expiryDate",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&item.dev_meta.expires_at)),
                        ]),
                    ));
                }
                credentials.push(obj(fields));
                let mut api_meta_fields = Vec::new();
                if !item.dev_meta.env_prefix.is_empty() {
                    api_meta_fields.push(obj(vec![
                        ("label", jstr("envPrefix")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.env_prefix)),
                    ]));
                }
                if !item.dev_meta.scope.is_empty() {
                    api_meta_fields.push(obj(vec![
                        ("label", jstr("scope")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.scope)),
                    ]));
                }
                if !api_meta_fields.is_empty() {
                    credentials.push(obj(vec![
                        ("type", jstr("custom-fields")),
                        ("id", jstr(base64url_encode(b"keyfold.meta.api"))),
                        ("label", jstr("Keyfold API")),
                        ("fields", JsonValue::Array(api_meta_fields)),
                    ]));
                }
            }
            "server" => {
                if !item.username.is_empty()
                    || protected_primary_username.is_some()
                    || !item.password.is_empty()
                {
                    let mut fields = vec![("type", jstr("basic-auth"))];
                    if !item.username.is_empty() {
                        fields.push((
                            "username",
                            obj(vec![
                                ("fieldType", jstr("string")),
                                ("value", jstr(&item.username)),
                            ]),
                        ));
                    } else if let Some(prot_user) = protected_primary_username {
                        fields.push((
                            "username",
                            obj(vec![
                                ("fieldType", jstr("concealed-string")),
                                ("value", jstr(prot_user)),
                            ]),
                        ));
                        exported_protected_primary_username = true;
                    }
                    if !item.password.is_empty() {
                        fields.push((
                            "password",
                            obj(vec![
                                ("fieldType", jstr("concealed-string")),
                                ("value", jstr(&item.password)),
                            ]),
                        ));
                    }
                    credentials.push(obj(fields));
                }
                if !item.dev_meta.ssh_private_key.is_empty() {
                    let key_type = infer_ssh_key_type(
                        &item.dev_meta.ssh_private_key,
                        &item.dev_meta.ssh_public_key,
                    );
                    let mut fields = vec![
                        ("type", jstr("ssh-key")),
                        ("keyType", jstr(key_type)),
                        (
                            "privateKey",
                            jstr(base64url_encode(item.dev_meta.ssh_private_key.as_bytes())),
                        ),
                    ];
                    if !item.dev_meta.ssh_public_key.is_empty() {
                        fields.push(("publicKey", jstr(&item.dev_meta.ssh_public_key)));
                    }
                    credentials.push(obj(fields));
                }
                let mut meta_fields = Vec::new();
                let effective_host = if !item.dev_meta.host.trim().is_empty() {
                    item.dev_meta.host.trim()
                } else {
                    item.domains.first().map(|s| s.trim()).unwrap_or("")
                };
                if !effective_host.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("host")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(effective_host)),
                    ]));
                }
                if !item.dev_meta.port.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("port")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.port)),
                    ]));
                }
                if !item.dev_meta.jump_host.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("jumpHost")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.jump_host)),
                    ]));
                }
                if !item.dev_meta.ssh_public_key.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("sshPublicKey")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.ssh_public_key)),
                    ]));
                }
                if meta_fields.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("itemKind")),
                        ("fieldType", jstr("string")),
                        ("value", jstr("server")),
                    ]));
                }
                credentials.push(obj(vec![
                    ("type", jstr("custom-fields")),
                    ("id", jstr(base64url_encode(b"keyfold.meta.server"))),
                    ("label", jstr("Keyfold Server")),
                    ("fields", JsonValue::Array(meta_fields)),
                ]));
            }
            "database" => {
                if !item.username.is_empty()
                    || protected_primary_username.is_some()
                    || !item.password.is_empty()
                {
                    let mut fields = vec![("type", jstr("basic-auth"))];
                    if !item.username.is_empty() {
                        fields.push((
                            "username",
                            obj(vec![
                                ("fieldType", jstr("string")),
                                ("value", jstr(&item.username)),
                            ]),
                        ));
                    } else if let Some(prot_user) = protected_primary_username {
                        fields.push((
                            "username",
                            obj(vec![
                                ("fieldType", jstr("concealed-string")),
                                ("value", jstr(prot_user)),
                            ]),
                        ));
                        exported_protected_primary_username = true;
                    }
                    if !item.password.is_empty() {
                        fields.push((
                            "password",
                            obj(vec![
                                ("fieldType", jstr("concealed-string")),
                                ("value", jstr(&item.password)),
                            ]),
                        ));
                    }
                    credentials.push(obj(fields));
                }
                let mut meta_fields = Vec::new();
                if !item.dev_meta.db_engine.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("dbEngine")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.db_engine)),
                    ]));
                }
                let effective_host = if !item.dev_meta.host.trim().is_empty() {
                    item.dev_meta.host.trim()
                } else {
                    item.domains.first().map(|s| s.trim()).unwrap_or("")
                };
                if !effective_host.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("host")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(effective_host)),
                    ]));
                }
                if !item.dev_meta.port.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("port")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.port)),
                    ]));
                }
                if !item.dev_meta.database_name.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("databaseName")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.database_name)),
                    ]));
                }
                if !item.dev_meta.ssl_mode.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("sslMode")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.dev_meta.ssl_mode)),
                    ]));
                }
                if meta_fields.is_empty() {
                    meta_fields.push(obj(vec![
                        ("label", jstr("itemKind")),
                        ("fieldType", jstr("string")),
                        ("value", jstr("database")),
                    ]));
                }
                credentials.push(obj(vec![
                    ("type", jstr("custom-fields")),
                    ("id", jstr(base64url_encode(b"keyfold.meta.database"))),
                    ("label", jstr("Keyfold Database")),
                    ("fields", JsonValue::Array(meta_fields)),
                ]));
            }
            _ => {
                // Preserve top-level secret/username on non-Login Secure Notes (e.g. URL-less 1Password
                // Password category items) inside a protected custom-fields group so roundtrip never
                // drops the password AND never leaks it into Login autofill (`F153`).
                let has_note_otp = !item.totp_secret.trim().is_empty()
                    || item
                        .sections
                        .iter()
                        .flat_map(|s| &s.fields)
                        .any(|f| f.field_type == "otp" && !f.value.trim().is_empty());
                let mut note_secret_fields = Vec::new();
                if has_note_otp {
                    note_secret_fields.push(obj(vec![
                        ("label", jstr("itemKind")),
                        ("fieldType", jstr("string")),
                        ("value", jstr("secureNote")),
                    ]));
                }
                let note_fmt = item.dev_meta.note_format.trim();
                if !note_fmt.is_empty() && !note_fmt.eq_ignore_ascii_case("text") {
                    note_secret_fields.push(obj(vec![
                        ("label", jstr("noteFormat")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(note_fmt)),
                    ]));
                }
                if !item.username.is_empty() {
                    note_secret_fields.push(obj(vec![
                        ("label", jstr("username")),
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.username)),
                    ]));
                } else if let Some(prot_user) = protected_primary_username {
                    note_secret_fields.push(obj(vec![
                        ("label", jstr("username")),
                        ("fieldType", jstr("concealed-string")),
                        ("value", jstr(prot_user)),
                    ]));
                    exported_protected_primary_username = true;
                }
                if !item.password.is_empty() {
                    note_secret_fields.push(obj(vec![
                        ("label", jstr("password")),
                        ("fieldType", jstr("concealed-string")),
                        ("value", jstr(&item.password)),
                    ]));
                }
                if !note_secret_fields.is_empty() {
                    credentials.push(obj(vec![
                        ("type", jstr("custom-fields")),
                        ("id", jstr(base64url_encode(b"keyfold.meta.note"))),
                        ("label", jstr("Keyfold Secure Note")),
                        ("fields", JsonValue::Array(note_secret_fields)),
                    ]));
                }
            }
        }

        // Preserve any SSH key stored in `dev_meta` on non-Server items (`database`, `apiCredential`,
        // `secureNote`, `login`) as custom fields (`SSH Private Key` concealed + `SSH Public Key`)
        // when not already represented in `sections` (`F476`/`F1170`/`F1174`), keeping the item's
        // original kind, web autofill domains, and attached passkeys intact across CXF roundtrips
        // without triggering `ssh-key` Server promotion or mixed-item passkey isolation.
        if item.item_kind != "server" {
            let ssh_priv_in_sections = !item.dev_meta.ssh_private_key.is_empty()
                && item
                    .sections
                    .iter()
                    .flat_map(|s| &s.fields)
                    .any(|f| f.value == item.dev_meta.ssh_private_key);
            let ssh_pub_in_sections = !item.dev_meta.ssh_public_key.is_empty()
                && item
                    .sections
                    .iter()
                    .flat_map(|s| &s.fields)
                    .any(|f| f.value == item.dev_meta.ssh_public_key);
            let mut attached_ssh_fields = Vec::new();
            if !item.dev_meta.ssh_private_key.is_empty() && !ssh_priv_in_sections {
                attached_ssh_fields.push(obj(vec![
                    ("label", jstr("SSH Private Key")),
                    ("fieldType", jstr("concealed-string")),
                    ("value", jstr(&item.dev_meta.ssh_private_key)),
                ]));
            }
            if !item.dev_meta.ssh_public_key.is_empty() && !ssh_pub_in_sections {
                attached_ssh_fields.push(obj(vec![
                    ("label", jstr("SSH Public Key")),
                    ("fieldType", jstr("string")),
                    ("value", jstr(&item.dev_meta.ssh_public_key)),
                ]));
            }
            if !attached_ssh_fields.is_empty() {
                credentials.push(obj(vec![
                    ("type", jstr("custom-fields")),
                    ("label", jstr("")),
                    ("fields", JsonValue::Array(attached_ssh_fields)),
                ]));
            }
        }

        // Export TOTP secrets preserving algorithm, digits, period, issuer, and per-OTP account
        // using an unambiguous structured tuple key preserving boundaries & case (`F278`).
        // Unconvertible OTP values (e.g. SHA512, 7-digit, HOTP, malformed URI) are preserved as
        // concealed custom fields instead of fabricating a wrong SHA1/6/30 TOTP (`F332`).
        let mut emitted_totps: BTreeSet<(String, &'static str, i64, i64, String, String)> =
            BTreeSet::new();
        let mut emit_totp =
            |raw_val: &str, creds_out: &mut Vec<JsonValue>| -> Option<Vec<(String, String)>> {
                let trimmed = raw_val.trim();
                if trimmed.is_empty() {
                    return Some(Vec::new());
                }
                // Use lossless multi-account parser (`F351`) so `otpauth-migration://` URIs carrying
                // multiple accounts export ALL TOTP entries (or fall back to concealed URI preservation
                // if any embedded entry is HOTP/SHA512/invalid).
                let parsed_list = keyfold_crypto::parse_otp_inputs_lossless(trimmed).ok()?;
                let mut exported_identities: Vec<(String, String)> =
                    Vec::with_capacity(parsed_list.len());
                for parsed in parsed_list {
                    let alg_str = match parsed.algorithm {
                        keyfold_crypto::TotpAlgorithm::Sha1 => "sha1",
                        keyfold_crypto::TotpAlgorithm::Sha256 => "sha256",
                    };
                    let secret = parsed.secret.as_str().to_string();
                    let period = parsed.period as i64;
                    let digits = i64::from(parsed.digits);
                    let issuer_opt = parsed.issuer;
                    let account_opt = parsed.account;
                    let acc_key = account_opt.as_deref().unwrap_or("").trim().to_string();
                    let iss_key = issuer_opt.as_deref().unwrap_or("").trim().to_string();
                    exported_identities.push((iss_key.clone(), acc_key.clone()));
                    let dedup_key = (secret.clone(), alg_str, digits, period, iss_key, acc_key);
                    if emitted_totps.insert(dedup_key) {
                        let mut fields = vec![
                            ("type", jstr("totp")),
                            ("secret", jstr(&secret)),
                            ("period", JsonValue::Int(period)),
                            ("digits", JsonValue::Int(digits)),
                            ("algorithm", jstr(alg_str)),
                        ];
                        if let Some(iss) = issuer_opt.as_deref().filter(|s| !s.trim().is_empty()) {
                            fields.push(("issuer", jstr(iss)));
                        }
                        if let Some(acc) =
                            account_opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
                        {
                            fields.push(("username", jstr(acc)));
                        }
                        creds_out.push(obj(fields));
                    }
                }
                Some(exported_identities)
            };
        let mut unconvertible_top_otps: Vec<JsonValue> = Vec::new();
        if emit_totp(&item.totp_secret, &mut credentials).is_none() {
            let top_trimmed = item.totp_secret.trim();
            let already_in_section = item.sections.iter().flat_map(|s| &s.fields).any(|f| {
                f.field_type == "otp" && f.value.trim() == top_trimmed
            });
            if !already_in_section && !top_trimmed.is_empty() {
                unconvertible_top_otps.push(obj(vec![
                    ("label", jstr("TOTP")),
                    ("fieldType", jstr("concealed-string")),
                    ("value", jstr(top_trimmed)),
                ]));
            }
        }

        // Export custom sections & fields, reconstructing structured CXF `address` sections
        // (`Address`, `Address 2`, ...) with `streetAddress`, `city`, `territory`, `country`,
        // `postalCode`, and linked `tel` losslessly (`F432`).
        let mut field_index = 0usize;
        for sec in &item.sections {
            let mut cxf_fields = Vec::new();
            let addr_count = sec.fields.iter().filter(|f| f.field_type == "address").count();
            let is_structured_addr_sec = is_structured_address_section(
                &sec.name,
                addr_count,
                addr_count == 0 && sec.fields.iter().any(|f| {
                    f.retained_role == crate::RetainedFieldRole::None
                        && ((f.field_type == "text" && matches!(f.label.as_str(), "State" | "Country"))
                            || (f.field_type == "tel" && f.label == "Phone"))
                }),
            );
            let mut addr_street = String::new();
            let mut addr_city = String::new();
            let mut addr_territory = String::new();
            let mut addr_country = String::new();
            let mut addr_postal = String::new();
            let mut addr_phone = String::new();
            let mut consumed_state = false;
            let mut consumed_country = false;
            let mut consumed_phone = false;
            for f in &sec.fields {
                if f.value.is_empty() && f.region.is_empty() && f.postal.is_empty() {
                    continue;
                }
                if exported_protected_primary_username
                    && !skipped_protected_primary_username
                    && f.is_primary_username
                    && f.field_type == "password"
                {
                    skipped_protected_primary_username = true;
                    continue;
                }
                if f.field_type == "otp" {
                    if let Some(exported_identities) = emit_totp(&f.value, &mut credentials) {
                        // Preserve any user-chosen custom OTP field label that cannot be
                        // reconstructed from the exported `totp` credential's `(issuer, account)`
                        // (`F842`) without duplicating the TOTP secret itself.
                        let trimmed_lbl = f.label.trim();
                        let label_reconstructable = exported_identities.iter().any(|(iss, acc)| {
                            if !iss.is_empty() && !acc.is_empty() {
                                trimmed_lbl == format!("{iss} ({acc})")
                            } else if !iss.is_empty() {
                                trimmed_lbl == iss
                            } else if !acc.is_empty() {
                                trimmed_lbl == acc
                            } else {
                                false
                            }
                        });
                        if !trimmed_lbl.is_empty()
                            && !crate::is_default_primary_totp_label(trimmed_lbl)
                            && !label_reconstructable
                        {
                            cxf_fields.push(obj(vec![
                                ("label", jstr("OTP Label")),
                                ("fieldType", jstr("string")),
                                ("value", jstr(trimmed_lbl)),
                            ]));
                        }
                    } else {
                        cxf_fields.push(obj(vec![
                            (
                                "label",
                                jstr(if f.label.trim().is_empty() {
                                    "TOTP"
                                } else {
                                    &f.label
                                }),
                            ),
                            ("fieldType", jstr("concealed-string")),
                            ("value", jstr(&f.value)),
                        ]));
                    }
                    continue;
                }
                if f.field_type == "address"
                    && keep_address_text(&f.label, is_structured_addr_sec, !sec.name.trim().is_empty())
                {
                    let summary = [f.value.as_str(), f.region.as_str(), f.postal.as_str()]
                        .into_iter().filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
                    if !summary.is_empty() {
                        let label = f.label.trim();
                        cxf_fields.push(obj(vec![
                            ("label", jstr(if label.is_empty() { "Address" } else { label })),
                            ("fieldType", jstr("string")),
                            ("value", jstr(summary)),
                        ]));
                    }
                }
                // A service field keeps its exchange ID even if the user
                // moves it to Address and gives it a postal component label.
                if is_structured_addr_sec && f.retained_role == crate::RetainedFieldRole::None {
                    if f.field_type == "address" {
                        addr_street = f.value.clone();
                        addr_city = f.region.clone();
                        addr_postal = f.postal.clone();
                        continue;
                    }
                    if f.field_type == "text" && f.label == "State" && !consumed_state {
                        addr_territory = f.value.clone();
                        consumed_state = true;
                        continue;
                    }
                    if f.field_type == "text" && f.label == "Country" && !consumed_country {
                        addr_country = f.value.clone();
                        consumed_country = true;
                        continue;
                    }
                    if f.field_type == "tel" && f.label == "Phone" && !consumed_phone {
                        addr_phone = f.value.clone();
                        consumed_phone = true;
                        continue;
                    }
                } else if f.field_type == "address" {
                    let mut addr_obj = vec![("type", jstr("address"))];
                    if !f.value.is_empty() {
                        addr_obj.push((
                            "streetAddress",
                            obj(vec![
                                ("fieldType", jstr("string")),
                                ("value", jstr(&f.value)),
                            ]),
                        ));
                    }
                    if !f.region.is_empty() {
                        addr_obj.push((
                            "city",
                            obj(vec![
                                ("fieldType", jstr("string")),
                                ("value", jstr(&f.region)),
                            ]),
                        ));
                    }
                    if !f.postal.is_empty() {
                        addr_obj.push((
                            "postalCode",
                            obj(vec![
                                ("fieldType", jstr("string")),
                                ("value", jstr(&f.postal)),
                            ]),
                        ));
                    }
                    credentials.push(obj(addr_obj));
                    continue;
                }
                // CXF has no field type for an address, so one goes out as a string. An
                // address with a user name or password in it goes out concealed: read back
                // (here or by another manager) it is protected, not shown as text.
                let cxf_ftype = match f.field_type.as_str() {
                    "password" | "question" => "concealed-string",
                    "email" => "email",
                    "url" if url_has_embedded_userinfo(&f.value) => "concealed-string",
                    _ => "string",
                };
                let mut field = vec![
                    ("label", jstr(&f.label)),
                    ("fieldType", jstr(cxf_ftype)),
                    ("value", jstr(&f.value)),
                ];
                if let Some(id) = f.retained_role.exchange_field_id(field_index, f.field_type == "text") {
                    field.push(("id", jstr(base64url_encode(id.as_bytes()))));
                }
                field_index += 1;
                cxf_fields.push(obj(field));
            }
            if is_structured_addr_sec
                && (!addr_street.is_empty()
                    || !addr_city.is_empty()
                    || !addr_territory.is_empty()
                    || !addr_country.is_empty()
                    || !addr_postal.is_empty()
                    || !addr_phone.is_empty())
            {
                let mut addr_obj = vec![("type", jstr("address"))];
                if !addr_street.is_empty() {
                    addr_obj.push((
                        "streetAddress",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&addr_street)),
                        ]),
                    ));
                }
                if !addr_city.is_empty() {
                    addr_obj.push((
                        "city",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&addr_city)),
                        ]),
                    ));
                }
                if !addr_territory.is_empty() {
                    addr_obj.push((
                        "territory",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&addr_territory)),
                        ]),
                    ));
                }
                if !addr_country.is_empty() {
                    addr_obj.push((
                        "country",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&addr_country)),
                        ]),
                    ));
                }
                if !addr_postal.is_empty() {
                    addr_obj.push((
                        "postalCode",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&addr_postal)),
                        ]),
                    ));
                }
                if !addr_phone.is_empty() {
                    addr_obj.push((
                        "tel",
                        obj(vec![
                            ("fieldType", jstr("string")),
                            ("value", jstr(&addr_phone)),
                        ]),
                    ));
                }
                credentials.push(obj(addr_obj));
            }
            if !cxf_fields.is_empty() {
                let mut cf_obj = vec![
                    ("type", jstr("custom-fields")),
                    ("label", jstr(&sec.name)),
                    ("fields", JsonValue::Array(cxf_fields)),
                ];
                if matches!(
                    sec.name.trim(),
                    "Keyfold Server" | "Keyfold Database" | "Keyfold API" | "Keyfold Secure Note"
                ) {
                    cf_obj.insert(1, ("id", jstr(base64url_encode(b"keyfold.user"))));
                }
                credentials.push(obj(cf_obj));
            }
        }
        if !unconvertible_top_otps.is_empty() {
            credentials.push(obj(vec![
                ("type", jstr("custom-fields")),
                ("label", jstr("")),
                ("fields", JsonValue::Array(unconvertible_top_otps)),
            ]));
        }

        if !item.notes.trim().is_empty() {
            credentials.push(obj(vec![
                ("type", jstr("note")),
                (
                    "content",
                    obj(vec![
                        ("fieldType", jstr("string")),
                        ("value", jstr(&item.notes)),
                    ]),
                ),
            ]));
        }

        // Preserve known passkey timestamps without fabricating creation or last-used times from
        // the export timestamp when a passkey's own timestamp is unknown (`F293`/`F1105`).
        let (created_secs, modified_secs) = if item.passkeys.is_empty() {
            (Some(timestamp_secs), Some(timestamp_secs))
        } else {
            let created = item
                .passkeys
                .iter()
                .filter_map(|p| (p.created_at_ms >= 1000).then_some(p.created_at_ms / 1000))
                .min();
            let modified = item
                .passkeys
                .iter()
                .filter_map(|p| (p.last_used_at_ms >= 1000).then_some(p.last_used_at_ms / 1000))
                .max();
            (created, modified)
        };
        let mut item_entries = vec![
            ("id", jstr(&item_id)),
            ("title", jstr(&item.title)),
            ("favorite", JsonValue::Bool(item.is_favorite)),
        ];
        if let Some(secs) = created_secs {
            item_entries.push(("creationAt", JsonValue::Int(secs)));
        }
        if let Some(secs) = modified_secs {
            item_entries.push(("modifiedAt", JsonValue::Int(secs)));
        }
        item_entries.push(("credentials", JsonValue::Array(credentials)));
        if !urls.is_empty() {
            item_entries.push(("scope", obj(vec![("urls", JsonValue::Array(urls))])));
        }
        cxf_items.push(obj(item_entries));
    }

    let collections: Vec<JsonValue> = collection_buckets
        .into_values()
        .map(|bucket| {
            let mut col_entries = vec![
                ("id", jstr(encode_cxf_binary_id(&bucket.cxf_id_seed))),
                ("title", jstr(&bucket.title)),
                ("items", JsonValue::Array(bucket.refs)),
            ];
            if !bucket.subtitle.is_empty() {
                col_entries.insert(2, ("subtitle", jstr(&bucket.subtitle)));
            }
            obj(col_entries)
        })
        .collect();

    let account = obj(vec![
        ("id", jstr(encode_cxf_binary_id(&format!("keyfold-account:{account_name}")))),
        ("username", jstr(account_name)),
        ("email", jstr("")),
        ("fullName", jstr(account_name)),
        ("collections", JsonValue::Array(collections)),
        ("items", JsonValue::Array(cxf_items)),
    ]);

    let doc = obj(vec![
        (
            "version",
            obj(vec![
                ("major", JsonValue::Int(1)),
                ("minor", JsonValue::Int(0)),
            ]),
        ),
        ("exporterRpId", jstr(KEYFOLD_EXPORTER_RP)),
        ("exporterDisplayName", jstr("Keyfold")),
        ("timestamp", JsonValue::Int(timestamp_secs)),
        ("accounts", JsonValue::Array(vec![account])),
    ]);

    doc.to_json_string()
}

/// Parses a Keyfold export request JSON (`{"accountName": "...", "timestampSecs": 123, "items": [...]}`)
/// and emits a standard FIDO CXF v1 JSON string.
pub fn export_request_json_to_cxf(input_bytes: &[u8]) -> Result<String, MigrationError> {
    if input_bytes.is_empty() {
        return Err(MigrationError::EmptyInput);
    }
    let text = core::str::from_utf8(input_bytes)
        .map_err(|_| MigrationError::UnsupportedFormat("invalid_utf8_export_input".to_string()))?;
    let root = parse_json(text)
        .ok_or_else(|| MigrationError::MalformedJson("invalid_export_request_json".to_string()))?;
    let account_name = root.get_str("accountName").unwrap_or("Keyfold");
    let timestamp_secs = root.get_i64("timestampSecs").unwrap_or(0);
    let raw_items = root
        .get("items")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MigrationError::MalformedJson("missing_items_array".to_string()))?;

    let mut items = Vec::with_capacity(raw_items.len());
    let mut item_vault_ids_owned: Vec<Option<String>> = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        if items.len() >= MAX_MIGRATION_ITEMS {
            return Err(MigrationError::TooManyItems);
        }
        let raw_vid = raw
            .get_str("sourceVaultId")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        item_vault_ids_owned.push(raw_vid);
        let domains = raw
            .get("domains")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        let mut passkeys = Vec::new();
        if let Some(raw_pks) = raw.get("passkeys").and_then(JsonValue::as_array) {
            for pk in raw_pks {
                let cred_id = pk.get_str("credentialId").unwrap_or("").trim().to_string();
                let rp_id = pk.get_str("rpId").unwrap_or("").trim().to_string();
                let priv_k = pk.get_str("privateKeyPkcs8").unwrap_or("").trim().to_string();
                if cred_id.is_empty() || rp_id.is_empty() || priv_k.is_empty() {
                    continue;
                }
                passkeys.push(MigratedPasskey {
                    credential_id: cred_id,
                    rp_id,
                    rp_name: pk.get_str("rpName").unwrap_or("").to_string(),
                    user_handle: pk.get_str("userHandle").unwrap_or("").to_string(),
                    user_name: pk.get_str("userName").unwrap_or("").to_string(),
                    user_display_name: pk.get_str("userDisplayName").unwrap_or("").to_string(),
                    private_key_pkcs8: priv_k,
                    cose_algorithm: pk.get_i64("coseAlgorithm").unwrap_or(i64::from(COSE_ALG_ES256))
                        as i32,
                    created_at_ms: pk.get_i64("createdAtMs").unwrap_or(0),
                    last_used_at_ms: pk.get_i64("lastUsedAtMs").unwrap_or(0),
                    origin: pk.get_str("origin").unwrap_or("").to_string(),
                    hmac_secret: pk.get_str("hmacSecret").unwrap_or("").to_string(),
                });
            }
        }

        let mut sections = Vec::new();
        if let Some(raw_secs) = raw.get("sections").and_then(JsonValue::as_array) {
            for sec in raw_secs {
                let mut fields = Vec::new();
                if let Some(raw_fs) = sec.get("fields").and_then(JsonValue::as_array) {
                    for f in raw_fs {
                        fields.push(MigratedExtraField {
                            field_type: f.get_str("type").unwrap_or("text").to_string(),
                            label: f.get_str("label").unwrap_or("").to_string(),
                            value: f.get_str("value").unwrap_or("").to_string(),
                            region: f.get_str("region").unwrap_or("").to_string(),
                            postal: f.get_str("postal").unwrap_or("").to_string(),
                            retained_role: f.get_str("id").map_or(crate::RetainedFieldRole::None, crate::RetainedFieldRole::from_field_id),
                            is_primary_username: f.get_bool("isPrimaryUsername").unwrap_or(false)
                                || f.get_str("id").is_some_and(|id| {
                                    id.eq_ignore_ascii_case(crate::PRIMARY_PROTECTED_USERNAME_FIELD_ID)
                                }),
                        });
                    }
                }
                sections.push(MigratedFieldSection {
                    name: sec.get_str("name").unwrap_or("").to_string(),
                    fields,
                });
            }
        }

        let dm = raw.get("devMeta");
        let dev_meta = MigratedDevMeta {
            provider: dm.and_then(|d| d.get_str("provider")).unwrap_or("").to_string(),
            endpoint: dm.and_then(|d| d.get_str("endpoint")).unwrap_or("").to_string(),
            env_prefix: dm.and_then(|d| d.get_str("envPrefix")).unwrap_or("").to_string(),
            expires_at: dm.and_then(|d| d.get_str("expiresAt")).unwrap_or("").to_string(),
            scope: dm.and_then(|d| d.get_str("scope")).unwrap_or("").to_string(),
            host: dm.and_then(|d| d.get_str("host")).unwrap_or("").to_string(),
            port: dm.and_then(|d| d.get_str("port")).unwrap_or("").to_string(),
            ssh_private_key: dm
                .and_then(|d| d.get_str("sshPrivateKey"))
                .unwrap_or("")
                .to_string(),
            ssh_public_key: dm
                .and_then(|d| d.get_str("sshPublicKey"))
                .unwrap_or("")
                .to_string(),
            jump_host: dm.and_then(|d| d.get_str("jumpHost")).unwrap_or("").to_string(),
            db_engine: dm.and_then(|d| d.get_str("dbEngine")).unwrap_or("").to_string(),
            database_name: dm
                .and_then(|d| d.get_str("databaseName"))
                .unwrap_or("")
                .to_string(),
            ssl_mode: dm.and_then(|d| d.get_str("sslMode")).unwrap_or("").to_string(),
            note_format: dm
                .and_then(|d| d.get_str("noteFormat"))
                .unwrap_or("")
                .to_string(),
        };

        items.push(MigratedVaultItem {
            source_id: raw
                .get_str("sourceId")
                .or_else(|| raw.get_str("id"))
                .unwrap_or("")
                .to_string(),
            source_vault: raw.get_str("sourceVault").unwrap_or("").to_string(),
            source_category: raw.get_str("sourceCategory").unwrap_or("").to_string(),
            item_kind: raw.get_str("itemKind").unwrap_or("login").to_string(),
            title: raw.get_str("title").unwrap_or("").to_string(),
            domains,
            username: raw.get_str("username").unwrap_or("").to_string(),
            password: raw.get_str("password").unwrap_or("").to_string(),
            totp_secret: raw.get_str("totpSecret").unwrap_or("").to_string(),
            notes: raw.get_str("notes").unwrap_or("").to_string(),
            is_favorite: raw.get_bool("isFavorite").unwrap_or(false),
            dev_meta,
            sections,
            source_had_passkeys: !passkeys.is_empty(),
            has_damaged_credentials: false,
            has_passkey_conflict: false,
            rejected_passkey_checks: Vec::new(),
            passkeys,
        });
    }

    let mut vaults: Vec<CxfExportVaultMeta> = Vec::new();
    if let Some(raw_vaults) = root.get("vaults").and_then(JsonValue::as_array) {
        for rv in raw_vaults {
            let id = rv.get_str("id").unwrap_or("").trim().to_string();
            if id.is_empty() {
                continue;
            }
            vaults.push(CxfExportVaultMeta {
                id,
                name: rv.get_str("name").unwrap_or("").to_string(),
                notes: rv.get_str("notes").unwrap_or("").to_string(),
            });
        }
    }

    let mut vault_notes: BTreeMap<String, String> = BTreeMap::new();
    if let Some(raw_notes) = root.get("vaultNotes").and_then(JsonValue::as_object) {
        for (k, v) in raw_notes {
            if let Some(note) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                vault_notes.insert(k.clone(), note.to_string());
            }
        }
    }

    let item_vault_ids: Vec<Option<&str>> = item_vault_ids_owned
        .iter()
        .map(|opt| opt.as_deref())
        .collect();
    Ok(export_items_to_cxf_json_with_vaults(
        account_name,
        &items,
        &item_vault_ids,
        &vaults,
        &vault_notes,
        timestamp_secs,
    ))
}
