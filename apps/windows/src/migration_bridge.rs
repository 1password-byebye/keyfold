//! Windows Desktop bridge to the shared `keyfold-migration` engine.
//!
//! Supports:
//! - Discovering active (`onepassword`) and reserved (`apple_passwords`, `chrome_edge`,
//!   `bitwarden`, `keepass`) migration providers from `keyfold_migration::MigrationRegistry`.
//! - Parsing 1Password `.1pux`, `.csv`, and live `op` CLI JSON strictly in RAM.
//! - Detecting installed 1Password CLI (`op` / `op.exe`) and streaming items through stdout
//!   pipes without ever writing a plaintext export file to disk.
//! - Committing parsed items into `VaultController` with configurable deduplication
//!   (`skip` / `overwrite` / `keep_both`) and optional post-import secure zero-overwrite shredding.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use keyfold_migration::{
    MigratedVaultItem, MigrationRegistry, secure_shred_export_file,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::models::{
    DevCredentialMeta, ExtraField, ExtraFieldType, FieldSection, LoginItem, VaultColor, VaultIcon,
    VaultItemKind,
};
use crate::vault::{SaveItemInput, VaultController};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpCliStatus {
    pub installed: bool,
    pub binary_path: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitMigratedItemInput {
    #[serde(default)]
    pub source_vault: String,
    pub item_kind: String,
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub is_favorite: bool,
    #[serde(default)]
    pub dev_meta: DevCredentialMeta,
    #[serde(default)]
    pub sections: Vec<CommitSectionInput>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitSectionInput {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fields: Vec<CommitFieldInput>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitFieldInput {
    #[serde(rename = "type")]
    pub field_type: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub postal: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationCommitReport {
    pub imported_count: usize,
    pub updated_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub created_vaults_count: usize,
    pub shredded_source_file: bool,
    pub errors: Vec<String>,
}

/// Returns all registered providers (1Password active + Apple Passwords / Chrome / Bitwarden / KeePass reserved)
/// along with live 1Password CLI (`op`) availability.
pub fn providers_payload() -> Value {
    let reg = MigrationRegistry::default();
    let providers: Value = serde_json::from_str(&reg.providers_json_string())
        .unwrap_or_else(|_| Value::Array(Vec::new()));
    let op_cli = detect_1password_cli();
    json!({
        "providers": providers,
        "opCli": op_cli,
    })
}

/// Probes standard OS locations and `PATH` for the official 1Password CLI (`op` / `op.exe`).
pub fn detect_1password_cli() -> OpCliStatus {
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("op")];

    #[cfg(target_os = "windows")]
    {
        candidates.push(PathBuf::from("op.exe"));
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(&local)
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Links")
                    .join("op.exe"),
            );
            candidates.push(PathBuf::from(&local).join("1PasswordCLI").join("op.exe"));
        }
        candidates.push(PathBuf::from(r"C:\Program Files\1Password CLI\op.exe"));
    }

    #[cfg(not(target_os = "windows"))]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin/op"));
        candidates.push(PathBuf::from("/usr/local/bin/op"));
        candidates.push(PathBuf::from("/usr/bin/op"));
    }

    for cand in candidates {
        if let Ok(out) = Command::new(&cand).arg("--version").output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ver.is_empty() {
                return OpCliStatus {
                    installed: true,
                    binary_path: Some(cand.to_string_lossy().into_owned()),
                    version: Some(ver),
                };
            }
        }
    }

    OpCliStatus {
        installed: false,
        binary_path: None,
        version: None,
    }
}

/// Parses raw migration file bytes (`.1pux`, `.csv`, or `op` JSON) via the shared Rust engine,
/// annotating duplicate matches against the currently unlocked vault.
pub fn preview_from_bytes(
    vault: &VaultController,
    provider_id: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<Value, String> {
    let reg = MigrationRegistry::default();
    let preview = reg
        .parse_for_provider(provider_id, filename, bytes)
        .map_err(|e| format!("解析迁移文件失败：{e}"))?;

    annotate_preview_with_duplicates(vault, &preview.to_json_string(), &preview.items)
}

/// Streams items directly from 1Password 8 Desktop via `op` CLI (Touch ID / Windows Hello)
/// strictly in RAM — zero plaintext files are ever written to disk.
pub fn preview_from_1password_cli_live(vault: &VaultController) -> Result<Value, String> {
    let cli = detect_1password_cli();
    let Some(bin) = cli.binary_path else {
        return Err("未检测到 1Password CLI (op)，请安装 1Password CLI 或使用 .1pux / .csv 文件导入".to_string());
    };

    let list_out = Command::new(&bin)
        .args(["item", "list", "--format=json"])
        .output()
        .map_err(|e| format!("启动 1Password CLI 失败：{e}"))?;
    if !list_out.status.success() {
        let err = String::from_utf8_lossy(&list_out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "1Password CLI 授权未完成，请确认已在 1Password 桌面端开启「与 1Password CLI 集成」".to_string()
        } else {
            format!("1Password CLI 读取失败：{err}")
        });
    }

    let listed: Vec<Value> = serde_json::from_slice(&list_out.stdout)
        .map_err(|e| format!("解析 1Password CLI 条目列表失败：{e}"))?;
    let mut detailed_items: Vec<Value> = Vec::with_capacity(listed.len());

    for entry in listed.iter().take(2000) {
        let Some(id) = entry.get("id").and_then(Value::as_str) else {
            continue;
        };
        let get_out = Command::new(&bin)
            .args(["item", "get", id, "--format=json", "--reveal"])
            .output()
            .map_err(|e| format!("读取 1Password 条目 {id} 失败：{e}"))?;
        if get_out.status.success()
            && let Ok(val) = serde_json::from_slice::<Value>(&get_out.stdout)
        {
            detailed_items.push(val);
        }
    }

    let combined = serde_json::to_vec(&detailed_items)
        .map_err(|e| format!("编码 1Password CLI 数据失败：{e}"))?;
    preview_from_bytes(vault, "onepassword", "op-live.json", &combined)
}

fn annotate_preview_with_duplicates(
    vault: &VaultController,
    raw_preview_json: &str,
    items: &[MigratedVaultItem],
) -> Result<Value, String> {
    let mut val: Value = serde_json::from_str(raw_preview_json)
        .map_err(|e| format!("编码迁移预览失败：{e}"))?;

    let existing = vault.snapshot()?.items;
    let mut existing_keys: BTreeMap<String, String> = BTreeMap::new();
    for ex in &existing {
        existing_keys.insert(dedup_key_for_existing(ex), ex.id.clone());
    }

    let mut dup_count = 0usize;
    let dup_flags: Vec<bool> = items
        .iter()
        .map(|it| {
            let k = dedup_key_for_migrated(it);
            let hit = existing_keys.contains_key(&k);
            if hit {
                dup_count += 1;
            }
            hit
        })
        .collect();

    if let Some(summary) = val.get_mut("summary").and_then(Value::as_object_mut) {
        summary.insert("duplicateCount".to_string(), json!(dup_count));
    }
    if let Some(arr) = val.get_mut("items").and_then(Value::as_array_mut) {
        for (idx, item_val) in arr.iter_mut().enumerate() {
            if let Some(obj) = item_val.as_object_mut() {
                let is_dup = dup_flags.get(idx).copied().unwrap_or(false);
                obj.insert("isDuplicate".to_string(), Value::Bool(is_dup));
            }
        }
    }
    Ok(val)
}

/// Encrypts and writes migrated items into the unlocked Keyfold vault with the chosen
/// deduplication policy (`skip`, `overwrite`, or `keep_both`) and vault allocation mode
/// (`preserve` to auto-recreate 1Password source vaults, or `single` to import into one vault).
pub fn commit_migrated_items(
    vault: &VaultController,
    items: Vec<CommitMigratedItemInput>,
    dedup_policy: &str,
    vault_mode: &str,
    target_vault_id: Option<&str>,
    shred_local_path: Option<&str>,
) -> Result<MigrationCommitReport, String> {
    let snap = vault.snapshot()?;
    if !snap.is_unlocked {
        return Err("请先解锁当前 Keyfold 身份后再执行迁移导入".to_string());
    }

    let mut created_vaults_count = 0usize;
    let mut vault_id_by_lower_name: BTreeMap<String, String> = BTreeMap::new();
    for v in &snap.vaults {
        vault_id_by_lower_name.insert(v.name.trim().to_ascii_lowercase(), v.id.clone());
    }
    let fallback_vault_id = if let Some(def) = snap.default_vault_id.clone() {
        def
    } else {
        let created = vault.create_vault("个人", VaultIcon::User, VaultColor::Indigo, "", true)?;
        created_vaults_count += 1;
        vault_id_by_lower_name.insert(created.name.to_ascii_lowercase(), created.id.clone());
        created.id
    };

    let mut existing_map: BTreeMap<String, String> = BTreeMap::new();
    for ex in &snap.items {
        existing_map.insert(
            dedup_key_parts(
                &ex.vault_id,
                ex.item_kind,
                ex.primary_domain(),
                &ex.dev_meta.host,
                &ex.username,
                &ex.title,
            ),
            ex.id.clone(),
        );
    }

    let mut report = MigrationCommitReport {
        imported_count: 0,
        updated_count: 0,
        skipped_count: 0,
        failed_count: 0,
        created_vaults_count,
        shredded_source_file: false,
        errors: Vec::new(),
    };

    for item in items {
        let resolved_vault_id = if vault_mode == "single" {
            target_vault_id
                .filter(|tid| snap.vaults.iter().any(|v| v.id == *tid))
                .map(str::to_string)
                .unwrap_or_else(|| fallback_vault_id.clone())
        } else {
            let src = item.source_vault.trim();
            if src.is_empty() {
                fallback_vault_id.clone()
            } else {
                let low = src.to_ascii_lowercase();
                if let Some(existing_vid) = vault_id_by_lower_name.get(&low) {
                    existing_vid.clone()
                } else {
                    let color = VaultColor::ALL
                        .get(vault_id_by_lower_name.len() % VaultColor::ALL.len())
                        .copied()
                        .unwrap_or_default();
                    let icon = infer_vault_icon(src);
                    match vault.create_vault(src, icon, color, "", false) {
                        Ok(created) => {
                            report.created_vaults_count += 1;
                            vault_id_by_lower_name.insert(low, created.id.clone());
                            created.id
                        }
                        Err(_) => fallback_vault_id.clone(),
                    }
                }
            }
        };

        let kind = parse_item_kind(&item.item_kind);
        let item_domains: Vec<String> = if !item.domains.is_empty() {
            item.domains.clone()
        } else if !item.domain.trim().is_empty() {
            vec![item.domain.clone()]
        } else {
            Vec::new()
        };
        let primary_dom = item_domains.first().map(String::as_str).unwrap_or("");
        let key = dedup_key_parts(
            &resolved_vault_id,
            kind,
            primary_dom,
            &item.dev_meta.host,
            &item.username,
            &item.title,
        );
        let matched_existing_id = existing_map.get(&key).cloned();

        let existing_id = match dedup_policy {
            "skip" => {
                if matched_existing_id.is_some() {
                    report.skipped_count += 1;
                    continue;
                }
                None
            }
            "overwrite" => matched_existing_id,
            _ => None, // "keep_both"
        };

        let sections = convert_sections(&item.sections);
        let input = SaveItemInput {
            existing_id: existing_id.clone(),
            vault_id: Some(resolved_vault_id),
            item_kind: kind,
            title: item.title.clone(),
            domain: primary_dom.to_string(),
            domains: Some(item_domains),
            username: item.username.clone(),
            password: item.password.clone(),
            totp_secret: item.totp_secret.clone(),
            notes: item.notes.clone(),
            dev_meta: item.dev_meta.clone(),
            sections: Some(sections),
        };

        match vault.save_item(input) {
            Ok(saved) => {
                if existing_id.is_some() {
                    report.updated_count += 1;
                } else {
                    report.imported_count += 1;
                    existing_map.insert(key, saved.id.clone());
                }
                if item.is_favorite && !saved.is_favorite {
                    let _ = vault.toggle_platform_favorite(&saved.group_key());
                }
            }
            Err(err) => {
                report.failed_count += 1;
                if report.errors.len() < 10 {
                    report.errors.push(format!("{}: {}", item.title, err));
                }
            }
        }
    }

    if let Some(raw_path) = shred_local_path.map(str::trim).filter(|s| !s.is_empty())
        && report.failed_count == 0
        && secure_shred_export_file(Path::new(raw_path)).is_ok()
    {
        report.shredded_source_file = true;
    }

    Ok(report)
}

fn infer_vault_icon(name: &str) -> VaultIcon {
    let low = name.to_ascii_lowercase();
    if low.contains("work") || name.contains("工作") || low.contains("company") || name.contains("公司") {
        VaultIcon::Work
    } else if low.contains("dev") || low.contains("ops") || low.contains("server") || low.contains("prod") || name.contains("运维") || name.contains("开发") {
        VaultIcon::Server
    } else if low.contains("family") || low.contains("home") || name.contains("家庭") {
        VaultIcon::House
    } else if low.contains("bank") || low.contains("finance") || low.contains("card") || name.contains("金融") || name.contains("财务") {
        VaultIcon::CreditCard
    } else if low.contains("personal") || low.contains("private") || name.contains("个人") || name.contains("私人") {
        VaultIcon::User
    } else {
        VaultIcon::Folder
    }
}

fn parse_item_kind(raw: &str) -> VaultItemKind {
    match raw {
        "apiCredential" => VaultItemKind::ApiCredential,
        "server" => VaultItemKind::Server,
        "database" => VaultItemKind::Database,
        "secureNote" => VaultItemKind::SecureNote,
        _ => VaultItemKind::Login,
    }
}

fn convert_sections(raw_sections: &[CommitSectionInput]) -> Vec<FieldSection> {
    if raw_sections.is_empty() {
        return vec![FieldSection {
            id: Uuid::new_v4().to_string(),
            name: String::new(),
            fields: Vec::new(),
        }];
    }
    raw_sections
        .iter()
        .map(|sec| FieldSection {
            id: Uuid::new_v4().to_string(),
            name: sec.name.clone(),
            fields: sec
                .fields
                .iter()
                .map(|f| ExtraField {
                    id: Uuid::new_v4().to_string(),
                    field_type: match f.field_type.as_str() {
                        "question" => ExtraFieldType::Question,
                        "password" => ExtraFieldType::Password,
                        "otp" => ExtraFieldType::Otp,
                        "url" => ExtraFieldType::Url,
                        "email" => ExtraFieldType::Email,
                        "tel" => ExtraFieldType::Tel,
                        "address" => ExtraFieldType::Address,
                        _ => ExtraFieldType::Text,
                    },
                    label: f.label.clone(),
                    value: f.value.clone(),
                    region: f.region.clone(),
                    postal: f.postal.clone(),
                })
                .collect(),
        })
        .collect()
}

fn dedup_key_for_existing(item: &LoginItem) -> String {
    dedup_key_parts(
        "",
        item.item_kind,
        item.primary_domain(),
        &item.dev_meta.host,
        &item.username,
        &item.title,
    )
}

fn dedup_key_for_migrated(item: &MigratedVaultItem) -> String {
    dedup_key_parts(
        "",
        parse_item_kind(&item.item_kind),
        item.primary_domain(),
        &item.dev_meta.host,
        &item.username,
        &item.title,
    )
}

fn dedup_key_parts(
    vault_scope: &str,
    kind: VaultItemKind,
    domain: &str,
    host: &str,
    username: &str,
    title: &str,
) -> String {
    let scope = match kind {
        VaultItemKind::Login => domain.trim().to_ascii_lowercase(),
        VaultItemKind::Server | VaultItemKind::Database => host.trim().to_ascii_lowercase(),
        _ => title.trim().to_ascii_lowercase(),
    };
    format!(
        "{}|{:?}|{}|{}|{}",
        vault_scope,
        kind,
        scope,
        username.trim().to_ascii_lowercase(),
        title.trim().to_ascii_lowercase()
    )
}
